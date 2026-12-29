// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// SEV-SNP on a Google Cloud Confidential VM: the producer, the verifier and
// the sealer.
//
// The guest asks the chip's secure processor for an attestation report through
// the kernel's configfs-tsm interface (tsm_configfs.go; Linux 6.7 or later),
// and for a sealing key through /dev/sev-guest (SNP_GET_DERIVED_KEY,
// gcp_sev_snp_seal.go).
//
// A report has 1184 bytes. The verifier here decides on these fields; their
// offsets are in gcp_sev_snp_verify.go, and what the attack record asks of the
// others is in sev_snp_policy.go (ADR 0033):
//
//   - POLICY (8 bytes): the guest policy; bit 19 allows DEBUG
//   - VMPL (4): the privilege level the report was requested at, 0 the highest
//   - SIGNATURE_ALGO (4): 1 is ECDSA P-384 with SHA-384
//   - SIGNING_KEY (3 bits): 0 the VCEK, 1 the VLEK
//   - REPORT_DATA (64): SHA-256 of the challenger's nonce, then zeros
//   - MEASUREMENT (48): SHA-384 over the pages the guest was launched with;
//     our Measurement, whole (ADR 0007)
//   - HOST_DATA (32): what the host set at launch
//   - REPORTED_TCB (8): the firmware versions the signing key is derived for
//   - CHIP_ID (64)
//   - SIGNATURE (512)
//
// The VCEK (Versioned Chip Endorsement Key) is the chip's own key for one TCB.
// AMD certifies it with the product line's ASK, and the ASK with its root, the
// ARK. The verifier:
//
//  1. takes the VCEK's certificate, by CHIP_ID and REPORTED_TCB, from its cache
//     or from AMD KDS, and holds it to the ASK and the ARK, which must be one
//     of the roots in the binary (ADR 0024)
//  2. verifies the ECDSA P-384 signature over the report under the VCEK
//  3. refuses another signing key or algorithm, a guest that allows DEBUG,
//     another VMPL, a REPORTED_TCB below the minimum, and what the attack
//     record refuses
//  4. holds REPORT_DATA to the challenger's nonce
//  5. holds HOST_DATA, where values are configured, and MEASUREMENT to the
//     acceptable ones
//
// The firmware derives the sealing key from the chip, the launch measurement
// and the guest policy, and the sealer encrypts under it with AES-256-GCM. A
// guest launched with other first pages does not get the same key. On Compute
// Engine those pages are Google's UEFI, and the operating system on the disk
// is not among them: tee.sealer both nests this key inside the vTPM's, sealed
// to the boot (sev_snp_vtpm_sealer.go, ADR 0037).

package tee

import (
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// GCPSEVProducerConfig configures the SEV-SNP producer.
type GCPSEVProducerConfig struct {
	// TSMReportDir is the configfs-tsm report directory. Default
	// DefaultTSMReportDir ("/sys/kernel/config/tsm/report").
	TSMReportDir string

	// VMPL is the Virtual Machine Privilege Level requested in the
	// attestation report (0–3). Default 0 = full guest privilege.
	VMPL uint32
}

// GCPSEVVerifierConfig configures the SEV-SNP verifier.
type GCPSEVVerifierConfig struct {
	// AMDKDSURL replaces https://kdsintf.amd.com, for a site that has a
	// mirror of AMD KDS.
	AMDKDSURL string

	// AMDRootPEM is the ASK+ARK chain (PEM) the worker's VCEK must chain
	// to — the operator's amd_cert_chain_path, as AMD KDS serves it; one
	// of each product line whose chips are accepted. Its root must be one
	// of the AMD roots this build pins (ARK-Milan, ARK-Genoa, ARK-Turin;
	// amd_roots.go, ADR 0024): the file names the product lines, the
	// binary names the trust anchor. There is no configured override.
	AMDRootPEM []byte

	// AcceptableMeasurements lists every launch measurement the verifier
	// will accept. When empty, falls back to VerifierSpec.ExpectedMeasurement.
	AcceptableMeasurements []Measurement

	// MinReportedTCB is the least REPORTED_TCB accepted, compared as one
	// 64-bit number; 0 sets none. SEVSNP has a floor for each component.
	MinReportedTCB uint64

	// SEVSNP holds the report to the attack record (ADR 0033): the TCB
	// floors per product, the platform's word, the guest's policy, the
	// mitigation vector and the chip. The zero value is the default policy:
	// the floors AMD's bulletins printed when they were read.
	SEVSNP SEVSNPPolicy

	// VMPL is the privilege level the attested workload runs at; a
	// report requested from any other level is refused. Default 0.
	VMPL uint32

	// Now is the clock a VCEK's validity is checked at; nil means time.Now.
	Now func() time.Time

	// VCEKCacheDir, when set, keeps the VCEKs that reports have verified
	// under on disk (one DER file per CHIP_ID and TCB) and reads them back
	// instead of asking AMD KDS again — KDS rate-limits (HTTP 429)
	// quickly, and a one-shot verifier such as `sagvd crosscloud-restore`
	// would otherwise ask on every run. A certificate read back is checked
	// exactly like a fresh one, so the cache is never trusted on its own.
	// Operators may pre-fill it for verifiers that cannot reach KDS.
	VCEKCacheDir string

	// AcceptableHostData, if not empty, lists the values of HOST_DATA that
	// are accepted: 32 bytes the hypervisor sets when it launches the
	// guest. No daemon's configuration sets it.
	AcceptableHostData [][32]byte
}

// GCPSEVProducer implements Producer using configfs-tsm reports.
type GCPSEVProducer struct {
	cfg         GCPSEVProducerConfig
	measurement Measurement // launch MEASUREMENT (full 48-byte SHA-384)
	policy      uint64      // guest POLICY, as the launch report carries it
	chipID      [64]byte    // CHIP_ID, as the launch report names it (ChipOf)

	mu  sync.Mutex
	tsm tsmReporter // nil once closed
}

// GCPSEVVerifier implements Verifier for SEV-SNP attestation reports.
type GCPSEVVerifier struct {
	cfg            GCPSEVVerifierConfig
	expected       Measurement
	acceptable     []Measurement
	minReportedTCB uint64

	chips *chipCertificates
}

// GCPSEVSealer implements Sealer with a key the firmware derives for
// this guest (SNP_GET_DERIVED_KEY on /dev/sev-guest): bound to the chip,
// the launch measurement and the guest policy, derived for every call
// and never stored. See gcp_sev_snp_seal.go.
type GCPSEVSealer struct {
	device  *os.File
	measure Measurement
	policy  uint64 // guest policy, as the launch report carries it
}

// ----------------------------------------------------------------------------
// Constructors
// ----------------------------------------------------------------------------

// NewGCPSEVProducer checks that this guest can request SEV-SNP reports
// through configfs-tsm and reads its launch measurement from a first
// report.
func NewGCPSEVProducer(cfg GCPSEVProducerConfig) (*GCPSEVProducer, error) {
	if cfg.TSMReportDir == "" {
		cfg.TSMReportDir = DefaultTSMReportDir
	}
	if cfg.VMPL > 3 {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"gcp-sev: vmpl must be 0..3",
			nil,
		)
	}
	if st, err := os.Stat(cfg.TSMReportDir); err != nil || !st.IsDir() {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("gcp-sev: no configfs-tsm report directory at %s (this binary must run inside a Confidential VM on Linux 6.7 or later)", cfg.TSMReportDir),
			err,
		)
	}
	return newGCPSEVProducer(cfg, configfsTSM{dir: cfg.TSMReportDir, provider: "sev_guest", fs: osTSMFS{}})
}

func newGCPSEVProducer(cfg GCPSEVProducerConfig, tsm tsmReporter) (*GCPSEVProducer, error) {
	p := &GCPSEVProducer{cfg: cfg, tsm: tsm}

	// Read a one-time report with a synthetic nonce just to extract the
	// launch MEASUREMENT field. After this, every Quote() call gets a
	// fresh report with the challenger's actual nonce.
	dummyNonce := make([]byte, NonceMinBytes)
	for i := range dummyNonce {
		dummyNonce[i] = byte(i)
	}
	report, err := sevSNPGuestReport(tsm, dummyNonce, cfg.VMPL)
	if err != nil {
		return nil, fmt.Errorf("gcp-sev: initial report: %w", err)
	}
	// MEASUREMENT is 48 bytes of SHA-384, carried whole (ADR 0007).
	p.measurement = append(Measurement(nil), report.Measurement[:]...)
	p.policy = report.Policy
	p.chipID = report.ChipID
	return p, nil
}

// NewGCPSEVVerifier constructs a verifier for SEV-SNP reports.
func NewGCPSEVVerifier(_ crypto.PublicKey, expected Measurement, cfg GCPSEVVerifierConfig) (*GCPSEVVerifier, error) {
	if len(cfg.AMDRootPEM) > 0 {
		// A chain that will be refused at the first handshake is refused
		// here, where the operator sees it at start.
		if _, err := VerifyAMDCertChains(cfg.AMDRootPEM); err != nil {
			return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "gcp-sev-snp: AMDRootPEM", err)
		}
	}
	if cfg.AMDKDSURL == "" {
		cfg.AMDKDSURL = "https://kdsintf.amd.com"
	}
	acc := cfg.AcceptableMeasurements
	if len(acc) == 0 {
		acc = []Measurement{expected}
	}
	return &GCPSEVVerifier{
		cfg:            cfg,
		expected:       expected,
		acceptable:     acc,
		minReportedTCB: cfg.MinReportedTCB,
		chips:          &chipCertificates{chainPEM: cfg.AMDRootPEM, kdsURL: cfg.AMDKDSURL, now: cfg.Now, cache: vcekCache{dir: cfg.VCEKCacheDir}},
	}, nil
}

// NewGCPSEVSealer constructs a sealer over an open /dev/sev-guest: its
// AEAD key is derived by the firmware for this chip, launch measurement
// and guest policy (the producer's Measurement and Policy).
func NewGCPSEVSealer(device *os.File, measure Measurement, policy uint64) *GCPSEVSealer {
	return &GCPSEVSealer{device: device, measure: measure, policy: policy}
}

// ----------------------------------------------------------------------------
// Producer / Verifier / Sealer
// ----------------------------------------------------------------------------

// Quote implements Producer: the report alone.
func (p *GCPSEVProducer) Quote(nonce Nonce) (Evidence, error) {
	ev, _, err := p.QuoteWithAux(nonce)
	return ev, err
}

// QuoteWithAux implements AuxblobProducer. Requests a report with
// REPORT_DATA = SHA-256(nonce) || zeros(32) and returns the raw report
// bytes (1184 bytes) as Evidence, with the certificate table configfs-tsm
// showed beside it (nil when the host wrote none). A report whose launch
// measurement differs from the one read at construction is refused: the
// workload this producer speaks for cannot change underneath it.
func (p *GCPSEVProducer) QuoteWithAux(nonce Nonce) (Evidence, []byte, error) {
	if len(nonce) < NonceMinBytes {
		return nil, nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"gcp-sev: nonce must be at least NonceMinBytes",
			nil,
		)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tsm == nil {
		return nil, nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"gcp-sev: producer closed",
			nil,
		)
	}
	report, err := sevSNPGuestReport(p.tsm, nonce, p.cfg.VMPL)
	if err != nil {
		return nil, nil, fmt.Errorf("gcp-sev: request report: %w", err)
	}
	if !Measurement(report.Measurement[:]).Equal(p.measurement) {
		return nil, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			"gcp-sev: report carries a different launch measurement than this producer was started with",
			nil,
		)
	}
	return Evidence(report.Raw), report.AuxBlob, nil
}

// reportWithData is QuoteWithAux for a REPORT_DATA the caller composes: the
// same lock, the same refusal of a report whose measurement moved.
func (p *GCPSEVProducer) reportWithData(reportData [64]byte) (*sevSNPReport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tsm == nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "gcp-sev: producer closed", nil)
	}
	report, err := sevSNPGuestReportWithData(p.tsm, reportData, p.cfg.VMPL)
	if err != nil {
		return nil, fmt.Errorf("gcp-sev: request report: %w", err)
	}
	if !Measurement(report.Measurement[:]).Equal(p.measurement) {
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			"gcp-sev: report carries a different launch measurement than this producer was started with", nil)
	}
	return report, nil
}

// Measurement returns the cached launch MEASUREMENT.
func (p *GCPSEVProducer) Measurement() Measurement {
	return p.measurement
}

// Policy returns the guest POLICY the launch report carries: what the
// sealer binds its key to, with the measurement.
func (p *GCPSEVProducer) Policy() uint64 {
	return p.policy
}

// Close stops the producer; later Quote calls fail.
func (p *GCPSEVProducer) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tsm = nil
	return nil
}

// verify parses the report, holds it to its chip's certificate and AMD's
// root, checks its signature, and holds the rest to the policy
// (afterSignature).
func (v *GCPSEVVerifier) verify(ev Evidence, nonce Nonce) (Measurement, *SEVSNPReportDetail, error) {
	var zero Measurement
	if len(nonce) < NonceMinBytes {
		return zero, nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"gcp-sev: challenger nonce too short",
			nil,
		)
	}
	if len(ev) < 1184 {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"gcp-sev: evidence shorter than SEV-SNP report (1184 bytes)",
			nil,
		)
	}

	report, err := parseSEVSNPReport(ev)
	if err != nil {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"gcp-sev: parse report",
			err,
		)
	}

	// The chip's certificate to AMD's root, and the ECDSA-P384 signature
	// over the report (excluding the signature field) under it.
	if err := v.chips.verify(report, fmt.Sprintf("%x-%d", report.ChipID, report.ReportedTCB)); err != nil {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"gcp-sev",
			err,
		)
	}

	return v.afterSignature(report, nonce, "gcp-sev", sevSigningKeyVCEK)
}

// afterSignature holds a parsed, signature-verified report to the policy:
// the signing key and algorithm, the guest's DEBUG bit, the VMPL, the
// minimum TCB, the attack record (ADR 0033), the challenger's nonce,
// HOST_DATA and the launch measurement. family prefixes every refusal;
// signingKey is the FLAGS.SIGNING_KEY the family's reports carry (the
// VCEK here, a VLEK on EC2 — aws_sev_snp.go, which checks the chain and
// the signature its own way and comes here for the rest).
func (v *GCPSEVVerifier) afterSignature(report *sevSNPReport, nonce Nonce, family string, signingKey uint8) (Measurement, *SEVSNPReportDetail, error) {
	var zero Measurement
	// Guest policy and report provenance, read from the now-verified
	// report: signed by the key this verifier checked, with the
	// algorithm it checked, for a non-debug guest at the expected VMPL.
	if report.SignatureAlgo != 1 || report.SigningKey != signingKey {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("%s: report signed with algorithm %d by key kind %d; this verifier accepts ECDSA P-384 (1) by the %s (%d)", family, report.SignatureAlgo, report.SigningKey, strings.ToUpper(sevSigningKeyName(signingKey)), signingKey),
			nil,
		)
	}
	if report.Policy&sevPolicyDebug != 0 {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			family+": guest policy allows DEBUG — the hypervisor can read this guest's memory",
			nil,
		)
	}
	if report.VMPL != v.cfg.VMPL {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: report requested at VMPL %d, expected %d", family, report.VMPL, v.cfg.VMPL),
			nil,
		)
	}

	// Reported TCB must be ≥ minimum (no rollback to vulnerable firmware).
	if report.ReportedTCB < v.minReportedTCB {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("%s: ReportedTCB %d below minimum %d", family, report.ReportedTCB, v.minReportedTCB),
			nil,
		)
	}
	snpDetail, err := checkSEVSNPPolicy(report, v.cfg.SEVSNP, family)
	if err != nil {
		return zero, nil, err
	}

	// Bind nonce.
	if !nonceMatchesReportData(report.ReportData, nonce) {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			family+": REPORT_DATA does not bind challenger nonce (replay?)",
			nil,
		)
	}

	// HOST_DATA policy (optional).
	if len(v.cfg.AcceptableHostData) > 0 {
		ok := false
		for _, hd := range v.cfg.AcceptableHostData {
			if hd == report.HostData {
				ok = true
				break
			}
		}
		if !ok {
			return zero, nil, shared_errors.Integrity(
				shared_errors.CodeSignatureInvalid,
				fmt.Sprintf("%s: HOST_DATA %x not in acceptable set", family, report.HostData),
				nil,
			)
		}
	}

	// The launch MEASUREMENT must be an acceptable one, compared whole (ADR
	// 0007).
	reported, mErr := MeasurementFromBytes(report.Measurement[:])
	if mErr != nil {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("%s: unexpected MEASUREMENT length: %v", family, mErr),
			nil,
		)
	}
	matched := false
	for _, m := range v.acceptable {
		if m.Equal(reported) {
			matched = true
			break
		}
	}
	if !matched {
		return zero, nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("%s: MEASUREMENT %x not in acceptable set", family, reported),
			nil,
		)
	}

	return reported, snpDetail, nil
}

// claimedSEV is what an SEV-SNP report says of its machine (Claimer): its
// launch measurement, the report over the nonce the first half of its
// REPORT_DATA binds; its signature, its chip's key and its TCB are not
// checked. family prefixes every refusal.
func claimedSEV(report *sevSNPReport, nonce Nonce, family string) (Measurement, error) {
	if !nonceMatchesReportData(report.ReportData, nonce) {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, family+": REPORT_DATA does not bind challenger nonce (replay?)", nil)
	}
	return append(Measurement(nil), report.Measurement[:]...), nil
}

// Claimed implements Claimer: the report's launch measurement, over this
// nonce.
func (v *GCPSEVVerifier) Claimed(ev Evidence, nonce Nonce) (Measurement, error) {
	report, err := parseSEVSNPReport(ev)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "gcp-sev: parse report", err)
	}
	return claimedSEV(report, nonce, "gcp-sev")
}

// Verify implements Verifier.
func (v *GCPSEVVerifier) Verify(ev Evidence, nonce Nonce) (Measurement, error) {
	m, _, err := v.verify(ev, nonce)
	return m, err
}

// VerifyDetailed is Verify with what the verifier read from the report
// beside the measurement: the product and the chip, the four TCB
// versions, the platform's word, the guest's policy, the mitigation
// vector, and the floor the report was held to (ADR 0033).
func (v *GCPSEVVerifier) VerifyDetailed(ev Evidence, nonce Nonce) (Measurement, *AttestationDetail, error) {
	m, d, err := v.verify(ev, nonce)
	if err != nil {
		return nil, nil, err
	}
	return m, &AttestationDetail{Provider: ProviderGCPSEVSNP, Product: d.Product, ChipIDHex: d.ChipIDHex, ReportedTCB: d.ReportedTCBRaw, SEVSNP: d}, nil
}

// writeFileAtomic writes data to path via a temporary file and rename,
// so a concurrent reader never sees a partial certificate.
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vcek-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Seal implements Sealer: AES-256-GCM under the key the firmware derives
// for this chip, measurement and policy, with aad bound in.
func (s *GCPSEVSealer) Seal(plaintext, aad []byte) ([]byte, error) {
	key, err := sevSNPDerivedKey(s.device, s.measure, s.policy)
	if err != nil {
		return nil, fmt.Errorf("gcp-sev-sealer: derive key: %w", err)
	}
	ciphertext, err := sevAEADSeal(key, plaintext, aad)
	zeroize(key)
	if err != nil {
		return nil, fmt.Errorf("gcp-sev-sealer: AEAD seal: %w", err)
	}
	return ciphertext, nil
}

// Unseal implements Sealer.
func (s *GCPSEVSealer) Unseal(sealed, aad []byte) ([]byte, error) {
	key, err := sevSNPDerivedKey(s.device, s.measure, s.policy)
	if err != nil {
		return nil, fmt.Errorf("gcp-sev-sealer: derive key: %w", err)
	}
	plaintext, err := sevAEADOpen(key, sealed, aad)
	zeroize(key)
	if err != nil {
		return nil, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"gcp-sev-sealer: AEAD open (another chip, launch measurement or guest policy?)",
			err,
		)
	}
	return plaintext, nil
}

// ----------------------------------------------------------------------------
// The report
// ----------------------------------------------------------------------------

type sevSNPReport struct {
	Raw         []byte
	Measurement [48]byte
	HostData    [32]byte
	ChipID      [64]byte
	ReportedTCB uint64
	ReportData  [64]byte

	// AuxBlob is what configfs-tsm showed beside the report: the
	// certificate table the host wrote (the VCEK among them); nil when
	// it showed none. Not part of the report and not signed by it.
	AuxBlob []byte

	Policy        uint64 // guest policy; bit 19 = DEBUG
	VMPL          uint32 // privilege level the report was requested at
	SignatureAlgo uint32 // 1 = ECDSA P-384 with SHA-384
	SigningKey    uint8  // 0 = VCEK, 1 = VLEK, 7 = none
}

// sevPolicyDebug is the guest-policy bit that lets the hypervisor read
// and modify guest memory. A debuggable guest's attestation says nothing
// about confidentiality, so the verifier refuses it.
const sevPolicyDebug = 1 << 19

// sevSNPGuestReport requests a report whose REPORT_DATA is
// SHA-256(nonce) || zeros(32) — the binding the verifier checks — and
// parses it. A report that does not echo the requested REPORT_DATA is
// refused: it does not answer this challenge.
//
// It is a variable so that a test can put a fake guest in its place.
var sevSNPGuestReport = func(tsm tsmReporter, nonce []byte, vmpl uint32) (*sevSNPReport, error) {
	var reportData [64]byte
	prefix := computeReportDataPrefix(nonce)
	copy(reportData[:], prefix[:])
	return sevSNPGuestReportWithData(tsm, reportData, vmpl)
}

// sevSNPGuestReportWithData requests a report whose REPORT_DATA is
// reportData, whole: the gcp-sev-snp-vtpm producer puts SHA-256 of its
// attestation key in the second half (ADR 0037).
var sevSNPGuestReportWithData = func(tsm tsmReporter, reportData [64]byte, vmpl uint32) (*sevSNPReport, error) {
	raw, aux, err := tsm.report(reportData, vmpl)
	if err != nil {
		return nil, err
	}
	report, err := parseSEVSNPReport(raw)
	if err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}
	if report.ReportData != reportData {
		return nil, errors.New("report does not carry the requested REPORT_DATA")
	}
	report.AuxBlob = aux
	return report, nil
}

func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Compile-time interface conformance.
var (
	_ Producer = (*GCPSEVProducer)(nil)
	_ Verifier = (*GCPSEVVerifier)(nil)
	_ Claimer  = (*GCPSEVVerifier)(nil)
	_ Sealer   = (*GCPSEVSealer)(nil)
)
