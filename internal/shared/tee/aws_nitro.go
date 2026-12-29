// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// AWS Nitro Enclaves: the producer and the verifier.
//
// An enclave has a Nitro Secure Module (NSM) at /dev/nsm. Given a nonce, and
// user data or a public key where the caller has them, it returns an
// attestation document: COSE_Sign1 in CBOR, signed under a certificate that
// names the enclave and chains to AWS's root. The document holds:
//
//   - the PCRs (Platform Configuration Registers): PCR0 is the enclave's image
//     and the Measurement here, PCR1 the kernel and boot ramfs, PCR2 the
//     application, PCR3 the parent's IAM role, PCR4 the parent instance, PCR8
//     the image's signing certificate
//   - the enclave's module id
//   - a timestamp, in milliseconds since the epoch, UTC
//   - the nonce, the user data and the public key of the request
//   - the signing certificate and the chain above it
//
// Verification (aws_nitro_cose.go holds the codec, written from AWS's
// specification of the document and RFC 9052 for the envelope):
//   1. Parse CBOR → COSE_Sign1 envelope; the protected header must say ES384
//   2. Decode the attestation document against its specification
//   3. Validate the certificate chain to the pinned AWS root at the time
//      of verification (cabundle[0] must be that root), no revocation
//   4. Verify the ECDSA P-384 signature over the Sig_structure
//   5. Check timestamp freshness
//   6. Compare the nonce with the challenger's; a document without one is refused
//   7. Refuse a debug-mode enclave (PCR0 all zeroes)
//   8. Compare PCR0 (or the configured PCR) with the acceptable set
//   9. Compare the other PCRs the configuration pins
//
// The producer speaks the NSM from its interface (aws_nitro_nsm.go, ADR
// 0036): NSM_IOCTL_RAW with the request AWS's NSM API sends, and it
// attests itself at start — a document over a random nonce, verified
// whole against the pinned root — before it serves.
//
// The NSM does not seal. An enclave's secrets are released through AWS KMS
// (ADR 0036): Decrypt with the attestation document as the recipient, under a
// key policy that requires the image (kms:RecipientAttestation:ImageSha384);
// KMS answers with a ciphertext only the enclave's key opens
// (aws_nitro_sealer.go).
//
// PCR0 is the digest of the image, so a rebuilt image has another PCR0 unless
// its build is reproducible.

package tee

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// AWSNitroProducerConfig configures a Nitro NSM producer.
type AWSNitroProducerConfig struct {
	// NSMDevicePath is the path to the NSM character device. Default
	// "/dev/nsm". Override only for testing or custom container runtimes.
	NSMDevicePath string

	// IncludePublicKey controls whether NSM_GET_ATTESTATION_DOC includes
	// an enclave-supplied public key in the attestation document. If
	// non-nil, the key is bound into the document so a verifier can use
	// it as the basis of subsequent encrypted communication.
	IncludePublicKey crypto.PublicKey

	// UserData is up to 1024 bytes of caller-controlled context bound
	// into the attestation. Use it to bind the attestation to a specific
	// session or job.
	UserData []byte

	// pinnedRoots replaces the built-in AWS root for the producer's
	// self-attestation. Unexported: only this package's tests set it, to
	// sign with a synthetic chain; a daemon always checks against AWS's.
	pinnedRoots [][]byte
}

// AWSNitroVerifierConfig configures a Nitro attestation document verifier.
type AWSNitroVerifierConfig struct {
	// PCRIndex selects which PCR to use as the measurement basis. PCR0
	// (enclave image hash) is the standard choice. Default 0.
	PCRIndex int

	// AcceptablePCRSet, if non-empty, lists every PCR0 value the verifier
	// will accept. This supports rolling deployments where two enclave
	// images are simultaneously valid (current + canary). When empty the
	// VerifierSpec.ExpectedMeasurement is used as a single-element set.
	AcceptablePCRSet []Measurement

	// PCRPins holds the document to PCRs beyond the measurement: by index,
	// the value each must carry. PCR1 and PCR2 pin the kernel and the
	// application, PCR3 the parent instance's IAM role, PCR4 the parent
	// instance, PCR8 the image's signing certificate. Pins narrow what the
	// measurement admits and never stand in for it: a debug-mode enclave
	// keeps its parent's PCR3 and PCR4 (ADR 0036), and is refused by its
	// zero PCR0 whatever the pins say.
	PCRPins map[int][]byte

	// MaxClockSkew is the largest acceptable difference between the
	// timestamp in the attestation document and the local clock.
	// Default 5 minutes. Tighter values reject delayed quotes.
	MaxClockSkew time.Duration

	// PinnedRoots replaces the built-in AWS root (DER), for a partition
	// that has a root of its own. No daemon's configuration sets it.
	PinnedRoots [][]byte

	// Now is the clock the verifier reads for the certificate chain's
	// validity and the timestamp's freshness. Default time.Now. An
	// offline audit of a captured document sets it to the capture time,
	// since the hypervisor's signing certificate expires hours later.
	Now func() time.Time
}

// AWSNitroProducer implements Producer using the NSM device.
type AWSNitroProducer struct {
	cfg         AWSNitroProducerConfig
	measurement Measurement // cached PCR0 read at construction

	mu        sync.Mutex
	nsmHandle *os.File // the NSM device handle, opened lazily
}

// AWSNitroVerifier implements Verifier for COSE_Sign1 attestation docs.
type AWSNitroVerifier struct {
	expected     Measurement
	acceptable   []Measurement // expanded set including expected
	pins         map[int][]byte
	pinOrder     []int
	maxClockSkew time.Duration
	pinnedRoots  [][]byte
	pcrIndex     int
	now          func() time.Time
}

// nitroDefinedPCRs are the PCRs a Nitro attestation document gives a
// meaning: the image, the kernel and boot ramfs, the application, the
// parent's IAM role, the parent instance, the image's signing certificate.
var nitroDefinedPCRs = []int{0, 1, 2, 3, 4, 8}

// NitroDocumentDetail is what the Nitro verifier read from an attestation
// document beyond the measurement, for the record that admits the enclave
// (ADR 0036): the enclave's module, the hypervisor's timestamp, the PCRs
// the document defines, the ones the policy pinned, and the digest of the
// user data when the enclave bound any. The hypervisor's own version is
// not in the document, so it is not here either.
type NitroDocumentDetail struct {
	ModuleID       string            `json:"module_id"`
	Timestamp      time.Time         `json:"timestamp"`
	PCRs           map[string]string `json:"pcrs"`
	Pinned         []int             `json:"pinned,omitempty"`
	UserDataSHA256 string            `json:"user_data_sha256,omitempty"`
}

// ----------------------------------------------------------------------------
// Constructors
// ----------------------------------------------------------------------------

// NewAWSNitroProducer opens the NSM device, attests this enclave to itself and
// keeps PCR0 as the measurement. Where the device is absent, as it is outside
// an enclave, or may not be opened, it refuses with a Structural error.
//
// An enclave launched in debug mode gets documents too, and their PCR0 is all
// zeroes. The producer starts there, and the verifier refuses what it sends.
func NewAWSNitroProducer(cfg AWSNitroProducerConfig) (*AWSNitroProducer, error) {
	if cfg.NSMDevicePath == "" {
		cfg.NSMDevicePath = "/dev/nsm"
	}
	if len(cfg.UserData) > 1024 {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"aws-nitro: user_data must be <= 1024 bytes",
			nil,
		)
	}

	p := &AWSNitroProducer{cfg: cfg}

	// Without the device there is no producer: nothing stands in for it.
	nsm, err := openNSMDevice(cfg.NSMDevicePath)
	if err != nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("aws-nitro: open NSM device %s (this binary must run inside a Nitro Enclave)", cfg.NSMDevicePath),
			err,
		)
	}
	p.nsmHandle = nsm

	// The producer attests itself before it serves (ADR 0036): a document
	// over a random nonce, verified whole — the envelope, the chain to the
	// pinned AWS root, the signature — carrying that nonce; PCR0, the
	// image, is taken from it. A device that answers anything else stops
	// the daemon here. A debug-mode enclave (PCR0 zero) still starts: the
	// source's verifier refuses it, on the record.
	selfNonce := make([]byte, 32)
	if _, err := rand.Read(selfNonce); err != nil {
		_ = nsm.Close()
		return nil, fmt.Errorf("aws-nitro: self-attestation nonce: %w", err)
	}
	doc, err := nsmGetAttestationDoc(nsm, nsmAttestationRequest{Nonce: selfNonce})
	if err != nil {
		_ = nsm.Close()
		return nil, fmt.Errorf("aws-nitro: self-attestation: %w", err)
	}
	report, err := AuditAWSNitroDocument(doc, cfg.pinnedRoots, time.Time{})
	if err != nil {
		_ = nsm.Close()
		return nil, fmt.Errorf("aws-nitro: self-attestation does not verify: %w", err)
	}
	if !bytes.Equal(report.Nonce, selfNonce) {
		_ = nsm.Close()
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			"aws-nitro: self-attestation: the NSM signed another nonce", nil)
	}
	pcr0 := report.PCRs[0]
	if len(pcr0) != 48 {
		_ = nsm.Close()
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("aws-nitro: self-attestation: PCR0 is %d bytes, not the 48 of SHA-384", len(pcr0)), nil)
	}
	p.measurement = append(Measurement(nil), pcr0...)
	return p, nil
}

// NewAWSNitroVerifier constructs a verifier pinned to a single expected
// measurement (or a set, via cfg.AcceptablePCRSet).
func NewAWSNitroVerifier(_ crypto.PublicKey, expected Measurement, cfg AWSNitroVerifierConfig) (*AWSNitroVerifier, error) {
	if cfg.MaxClockSkew == 0 {
		cfg.MaxClockSkew = 5 * time.Minute
	}
	if len(cfg.PinnedRoots) == 0 {
		cfg.PinnedRoots = awsNitroPinnedRoots()
	}
	if len(cfg.PinnedRoots) == 0 {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"aws-nitro: no pinned root certificate",
			nil,
		)
	}
	for i, der := range cfg.PinnedRoots {
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("aws-nitro: pinned root %d is not a DER certificate", i),
				err,
			)
		}
	}
	if cfg.PCRIndex < 0 || cfg.PCRIndex > nitroPCRMax {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("aws-nitro: PCR index %d is outside 0..%d", cfg.PCRIndex, nitroPCRMax),
			nil,
		)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	acc := cfg.AcceptablePCRSet
	if len(acc) == 0 {
		acc = []Measurement{expected}
	}
	pins := make(map[int][]byte, len(cfg.PCRPins))
	var order []int
	for i, value := range cfg.PCRPins {
		var refusal string
		switch {
		case i == cfg.PCRIndex:
			refusal = fmt.Sprintf("aws-nitro: PCR%d is the measurement itself; it is pinned as the expected measurement", i)
		case !slices.Contains(nitroDefinedPCRs, i):
			refusal = fmt.Sprintf("aws-nitro: PCR%d is not one a Nitro attestation document defines (0, 1, 2, 3, 4, 8)", i)
		case len(value) != 48:
			refusal = fmt.Sprintf("aws-nitro: the PCR%d pin is %d bytes; Nitro PCRs are SHA-384, 48 bytes", i, len(value))
		case Measurement(value).IsZero():
			refusal = fmt.Sprintf("aws-nitro: the PCR%d pin is zero, which measures nothing", i)
		}
		if refusal != "" {
			return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, refusal, nil)
		}
		pins[i] = append([]byte(nil), value...)
		order = append(order, i)
	}
	slices.Sort(order)
	return &AWSNitroVerifier{
		expected:     expected,
		acceptable:   acc,
		pins:         pins,
		pinOrder:     order,
		maxClockSkew: cfg.MaxClockSkew,
		pinnedRoots:  cfg.PinnedRoots,
		pcrIndex:     cfg.PCRIndex,
		now:          cfg.Now,
	}, nil
}

// ----------------------------------------------------------------------------
// Producer / Verifier / Sealer implementations
// ----------------------------------------------------------------------------

// Quote implements Producer: the attestation document over the challenger's
// nonce, as the NSM returned it.
func (p *AWSNitroProducer) Quote(nonce Nonce) (Evidence, error) {
	if len(nonce) < NonceMinBytes {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"aws-nitro: nonce must be at least NonceMinBytes",
			nil,
		)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nsmHandle == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"aws-nitro: NSM handle not open (producer was closed)",
			nil,
		)
	}

	doc, err := nsmGetAttestationDoc(p.nsmHandle, nsmAttestationRequest{
		Nonce:     nonce,
		UserData:  p.cfg.UserData,
		PublicKey: p.cfg.IncludePublicKey,
	})
	if err != nil {
		return nil, fmt.Errorf("aws-nitro: NSM_GET_ATTESTATION_DOC: %w", err)
	}
	return Evidence(doc), nil
}

// Measurement returns the cached PCR0 read at construction.
func (p *AWSNitroProducer) Measurement() Measurement {
	return p.measurement
}

// Close releases the NSM device handle. Idempotent.
func (p *AWSNitroProducer) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nsmHandle == nil {
		return nil
	}
	err := p.nsmHandle.Close()
	p.nsmHandle = nil
	return err
}

// Verify implements Verifier. It parses the COSE_Sign1 attestation
// document, validates the certificate chain to a pinned AWS root at the
// verifier's clock, verifies the COSE signature, checks freshness, and
// compares the nonce and the PCR against the expected values.
func (v *AWSNitroVerifier) Verify(ev Evidence, nonce Nonce) (Measurement, error) {
	m, _, err := v.verify(ev, nonce)
	return m, err
}

// VerifyDetailed implements DetailedVerifier: the verdict and what the
// document said beyond PCR0, for the record that admits the enclave.
func (v *AWSNitroVerifier) VerifyDetailed(ev Evidence, nonce Nonce) (Measurement, *AttestationDetail, error) {
	m, doc, err := v.verify(ev, nonce)
	if err != nil {
		return m, nil, err
	}
	d := &NitroDocumentDetail{ModuleID: doc.ModuleID, Timestamp: doc.Timestamp.UTC(), PCRs: map[string]string{}, Pinned: slices.Clone(v.pinOrder)}
	for _, i := range nitroDefinedPCRs {
		if p, ok := doc.PCRs[i]; ok {
			d.PCRs[strconv.Itoa(i)] = hex.EncodeToString(p)
		}
	}
	if len(doc.UserData) > 0 {
		sum := sha256.Sum256(doc.UserData)
		d.UserDataSHA256 = hex.EncodeToString(sum[:])
	}
	return m, &AttestationDetail{Provider: ProviderAWSNitro, Nitro: d}, nil
}

func (v *AWSNitroVerifier) verify(ev Evidence, nonce Nonce) (Measurement, *nitroAttestationDoc, error) {
	var zero Measurement
	if len(nonce) < NonceMinBytes {
		return zero, nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"aws-nitro: challenger nonce too short",
			nil,
		)
	}
	if len(ev) < 64 {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"aws-nitro: evidence too short for COSE_Sign1",
			nil,
		)
	}
	now := v.now()

	// 1–4. Envelope, document, chain at now, signature.
	_, doc, _, err := verifyNitroEnvelope(ev, v.pinnedRoots, now)
	if err != nil {
		return zero, nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "aws-nitro: the attestation document does not verify", err)
	}

	// 5. Check freshness.
	skew := now.Sub(doc.Timestamp).Abs()
	if skew > v.maxClockSkew {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("aws-nitro: timestamp skew %v exceeds max %v", skew, v.maxClockSkew),
			nil,
		)
	}

	// 6. Check nonce binding.
	if !nonceMatches(doc.Nonce, nonce) {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"aws-nitro: nonce in attestation doc does not match challenger nonce",
			nil,
		)
	}

	// 7. Refuse a debug-mode enclave: its PCR0 is all zeroes.
	if isDebugAttestation(doc) {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"aws-nitro: debug-mode enclave rejected (production verifier)",
			nil,
		)
	}

	// 8. Extract selected PCR and check against acceptable set.
	pcr, ok := doc.PCRs[v.pcrIndex]
	if !ok {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("aws-nitro: attestation doc missing PCR%d", v.pcrIndex),
			nil,
		)
	}
	reported, mErr := MeasurementFromBytes(pcr)
	if mErr != nil {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("aws-nitro: unexpected PCR%d length: %v", v.pcrIndex, mErr),
			nil,
		)
	}

	matched := false
	for _, ok := range v.acceptable {
		if ok.Equal(reported) {
			matched = true
			break
		}
	}
	if !matched {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("aws-nitro: PCR%d not in acceptable set (got %x)", v.pcrIndex, reported),
			nil,
		)
	}

	// 9. The PCRs the policy pins beyond the measurement.
	for _, i := range v.pinOrder {
		got, ok := doc.PCRs[i]
		if !ok || subtle.ConstantTimeCompare(got, v.pins[i]) != 1 {
			return zero, nil, shared_errors.Integrity(
				shared_errors.CodeSignatureInvalid,
				fmt.Sprintf("aws-nitro: PCR%d is not the pinned value (got %x)", i, got),
				nil,
			)
		}
	}
	return reported, doc, nil
}

// ----------------------------------------------------------------------------
// The NSM device
// ----------------------------------------------------------------------------

// openNSMDevice opens the NSM device for reading and writing. It is a variable
// so that a test can open another file in its place.
var openNSMDevice = func(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR, 0)
}

func nonceMatches(docNonce, challengerNonce []byte) bool {
	if len(docNonce) != len(challengerNonce) {
		return false
	}
	return subtle.ConstantTimeCompare(docNonce, challengerNonce) == 1
}

func isDebugAttestation(doc *nitroAttestationDoc) bool {
	// PCR0 is the SHA-384 of the enclave's image, and all zeroes in debug
	// mode. A document without PCR0 is refused with the debug ones.
	if doc == nil {
		return true
	}
	pcr0, ok := doc.PCRs[0]
	if !ok {
		return true
	}
	for _, b := range pcr0 {
		if b != 0 {
			return false
		}
	}
	return true
}

// Compile-time interface conformance.
var (
	_ Producer = (*AWSNitroProducer)(nil)
	_ Verifier = (*AWSNitroVerifier)(nil)
	_ Sealer   = (*AWSNitroSealer)(nil)
)
