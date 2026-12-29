// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"encoding/binary"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Simulated is a TEE in software, for development and tests. It isolates
// nothing: its attestation key is an Ed25519 key in this process's memory, and
// its sealing key follows from the measurement, which is no secret. A daemon
// runs it only with tee.insecure_simulation set.
type Simulated struct {
	measurement Measurement
	pub         crypto.PublicKey
	priv        crypto.PrivateKey
	sealingKey  []byte // 32 bytes, derived from the measurement
}

// simulatedEvidenceMagic is what the Evidence of a simulated TEE begins with.
// The whole is, in this order:
//
//	magic          15 bytes
//	nonce length   4 bytes, big-endian
//	nonce
//	measurement    32 bytes
//	signature      64 bytes, Ed25519 over measurement || nonce
const simulatedEvidenceMagic = "SAGV-TEE-SIM-V1"

// NewSimulated makes a Simulated TEE whose measurement is
// MeasurementOf(workloadDescriptor). A seed of 32 bytes gives its attestation
// key; with a nil seed the key is random.
func NewSimulated(workloadDescriptor []byte, seed []byte) (*Simulated, error) {
	m := MeasurementOf(workloadDescriptor)

	var pub crypto.PublicKey
	var priv crypto.PrivateKey
	var err error
	if seed == nil {
		pub, priv, err = crypto.GenerateEd25519(nil)
	} else {
		if len(seed) != crypto.Ed25519SeedSize {
			return nil, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				"tee: seed must be 32 bytes",
				nil,
			)
		}
		pub, priv, err = crypto.Ed25519FromSeed(seed)
	}
	if err != nil {
		return nil, err
	}

	// The sealing key is SHA-256(measurement || "sealing-key"): whoever knows
	// the measurement has it.
	sealing := crypto.SHA256Slice(append(append([]byte(nil), m[:]...), []byte("sealing-key")...))

	return &Simulated{
		measurement: m,
		pub:         pub,
		priv:        priv,
		sealingKey:  sealing,
	}, nil
}

// PublicKey returns the Ed25519 public key that verifies this TEE's Evidence.
// A peer's configuration pins it.
func (s *Simulated) PublicKey() crypto.PublicKey {
	return s.pub
}

// Measurement returns the fixed measurement this simulator attests to.
func (s *Simulated) Measurement() Measurement {
	return s.measurement
}

// Quote implements Producer. The Evidence is laid out as
// simulatedEvidenceMagic says. A nonce shorter than NonceMinBytes is refused.
func (s *Simulated) Quote(nonce Nonce) (Evidence, error) {
	if len(nonce) < NonceMinBytes {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"tee: nonce must be at least NonceMinBytes of entropy",
			nil,
		)
	}

	signedBlob := append(append([]byte(nil), s.measurement[:]...), nonce...)
	sig, err := crypto.Sign(s.priv, signedBlob)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString(simulatedEvidenceMagic)
	var nlen [4]byte
	binary.BigEndian.PutUint32(nlen[:], uint32(len(nonce)))
	buf.Write(nlen[:])
	buf.Write(nonce)
	buf.Write(s.measurement[:])
	buf.Write(sig)
	return buf.Bytes(), nil
}

// Seal implements Sealer. AAD binds sealed material to external context
// (session, manifest, component identity).
func (s *Simulated) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce, ct, err := crypto.Seal(s.sealingKey, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return append(nonce, ct...), nil
}

// Unseal reverses Seal.
func (s *Simulated) Unseal(sealed, aad []byte) ([]byte, error) {
	if len(sealed) < crypto.GCMNonceSize+crypto.GCMTagSize {
		return nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: sealed blob too short",
			nil,
		)
	}
	nonce := sealed[:crypto.GCMNonceSize]
	ct := sealed[crypto.GCMNonceSize:]
	return crypto.Open(s.sealingKey, nonce, ct, aad)
}

// ---- simulated verifier ----------------------------------------------------

// SimulatedVerifier verifies Evidence produced by a specific Simulated
// instance. The verifier needs only the attestor's public key and the
// measurement it expects (the expected measurement acts as the policy
// "this code, and no other").
type SimulatedVerifier struct {
	attestorPub crypto.PublicKey
	expected    Measurement
}

// NewSimulatedVerifier builds a SimulatedVerifier.
func NewSimulatedVerifier(attestorPub crypto.PublicKey, expected Measurement) *SimulatedVerifier {
	return &SimulatedVerifier{attestorPub: attestorPub, expected: expected}
}

// Verify implements Verifier. A nonce shorter than NonceMinBytes is refused
// here too, whatever the producer took.
func (v *SimulatedVerifier) Verify(ev Evidence, nonce Nonce) (Measurement, error) {
	var zero Measurement
	if len(nonce) < NonceMinBytes {
		return zero, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"tee: challenger nonce must be at least NonceMinBytes of entropy",
			nil,
		)
	}
	nonceBytes, mBytes, sig, err := parseSimulated(ev)
	if err != nil {
		return zero, err
	}

	// Nonce must match challenger's nonce exactly.
	if !bytes.Equal(nonceBytes, nonce) {
		return zero, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: evidence nonce mismatch (replay?)",
			nil,
		)
	}

	// Measurement must match expected.
	m := append(Measurement(nil), mBytes...)
	if !m.Equal(v.expected) {
		return zero, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: measurement differs from expected (wrong workload)",
			nil,
		)
	}

	// Signature must verify under attestor public key.
	if err := v.attested(mBytes, nonceBytes, sig); err != nil {
		return zero, err
	}
	return m, nil
}

// attested holds the evidence's signature to this verifier's attestor: over
// the measurement and the nonce, in that order.
func (v *SimulatedVerifier) attested(measurement, nonce, sig []byte) error {
	return crypto.Verify(v.attestorPub, append(append([]byte(nil), measurement...), nonce...), sig)
}

// parseSimulated reads a simulated TEE's evidence: the nonce it was made
// over, the measurement it names and its attestor's signature over the two.
func parseSimulated(ev Evidence) (nonce, measurement, sig []byte, err error) {
	const magic = simulatedEvidenceMagic
	if len(ev) < len(magic)+4 {
		return nil, nil, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: evidence too short",
			nil,
		)
	}
	if string(ev[:len(magic)]) != magic {
		return nil, nil, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: evidence magic mismatch",
			nil,
		)
	}
	off := len(magic)
	nlen := binary.BigEndian.Uint32(ev[off : off+4])
	off += 4
	// The sum is a uint64. In a uint32 a nonce length near 2^32-1 would wrap
	// it around to a small number, the check would pass, and the slice below
	// would reach past the evidence.
	totalNeeded := uint64(nlen) + uint64(crypto.HashSize) + uint64(crypto.Ed25519SignatureSize)
	if nlen == 0 || uint64(len(ev)-off) < totalNeeded {
		return nil, nil, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"tee: evidence truncated",
			nil,
		)
	}
	nonce = ev[off : off+int(nlen)]
	off += int(nlen)
	measurement = ev[off : off+crypto.HashSize]
	off += crypto.HashSize
	sig = ev[off : off+crypto.Ed25519SignatureSize]
	return nonce, measurement, sig, nil
}

// Claimed implements Claimer: the measurement the evidence names, over this
// nonce, under the signature of this verifier's attestor. A simulated TEE has
// no chip maker; its attestor's key, which a policy pins with the machine
// (failover.PinnedVerifier), stands in for one and does not depend on when it
// is read. The measurement is not held to the one this verifier expects:
// whoever reads the claim holds it to the measurements it pins.
func (v *SimulatedVerifier) Claimed(ev Evidence, nonce Nonce) (Measurement, error) {
	nonceBytes, mBytes, sig, err := parseSimulated(ev)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(nonceBytes, nonce) {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "tee: evidence nonce mismatch (replay?)", nil)
	}
	if err := v.attested(mBytes, nonceBytes, sig); err != nil {
		return nil, err
	}
	return append(Measurement(nil), mBytes...), nil
}

// Ensure Simulated satisfies Producer and Sealer at compile time.
var (
	_ Producer = (*Simulated)(nil)
	_ Sealer   = (*Simulated)(nil)
	_ Verifier = (*SimulatedVerifier)(nil)
	_ Claimer  = (*SimulatedVerifier)(nil)
)
