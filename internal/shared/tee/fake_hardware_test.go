// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// The fake hardware the integration tests run on.
//
// An adapter calls its hardware and its vendor through package-level
// variables. installAWSNitroFake and installSEVSNPFake put functions of this
// process in their place, so a test drives Quote, Verify, Seal and Unseal on
// a machine that has neither TEE.
//
// The Nitro fake answers at the ioctl. It signs a genuine CBOR attestation
// document, in a genuine COSE_Sign1 envelope, under a synthetic chain of
// five P-384 certificates (aws_nitro_fixture_test.go), and the verifier
// under test pins the root of that chain. All of the parsing, chain and
// signature code runs; only the NSM device and KMS are fakes.
//
// The SEV-SNP fake makes no 1184-byte report. It carries the fields the
// verifier reads as JSON signed with Ed25519, and replaces the functions
// that parse a report, check AMD's chain and check the chip's signature.
// Those are tested on captured hardware reports in
// gcp_sev_snp_verify_test.go.

package tee

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	shared_crypto "github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// teeFakeMu lets one fake be installed at a time. What a fake replaces is
// package-level variables, so two at once would race. The top-level
// integration tests therefore do not call t.Parallel(); they run one after
// another under this mutex.
var teeFakeMu sync.Mutex

// fakeMagic prefixes every envelope of the fake hardware, so that one given
// to a real parser is refused at its first bytes.
const fakeMagic = "VG-FAKE-TEE-v1\x00"

// fakeAttestation is what the fake SEV-SNP guest emits in place of a report:
// the launch MEASUREMENT, REPORT_DATA, CHIP_ID, HOST_DATA and the reported
// TCB, as JSON signed with Ed25519.
type fakeAttestation struct {
	Format      string         `json:"format"`
	Nonce       []byte         `json:"nonce"`
	Measurement [32]byte       `json:"measurement"`
	Timestamp   int64          `json:"timestamp"`
	UserData    []byte         `json:"user_data,omitempty"`
	PCRs        map[int][]byte `json:"pcrs,omitempty"`
	ChipID      [64]byte       `json:"chip_id"`
	HostData    [32]byte       `json:"host_data"`
	ReportData  [64]byte       `json:"report_data"`
	ReportedTCB uint64         `json:"reported_tcb"`
}

// fakeHardware is one fake machine: an Ed25519 attestation key, and the
// measurement, PCRs, chip and host data that its label determines.
type fakeHardware struct {
	label       string
	pub         shared_crypto.PublicKey
	priv        shared_crypto.PrivateKey
	measure     Measurement
	pcrs        map[int][]byte
	nitro       *nitroTestChain // set by installAWSNitroFake
	nitroKMS    *fakeNitroKMS   // set by installAWSNitroFake
	chipID      [64]byte
	hostData    [32]byte
	reportedTCB uint64
}

func newFakeHardware(t testing.TB, label string) *fakeHardware {
	t.Helper()
	seed := shared_crypto.SHA256Slice([]byte("vg-fake-tee-seed-" + label))
	pub, priv, err := shared_crypto.Ed25519FromSeed(seed)
	if err != nil {
		t.Fatalf("fake hardware: ed25519 seed: %v", err)
	}
	measure := MeasurementOf([]byte("vg-fake-workload-" + label))

	fh := &fakeHardware{
		label:       label,
		pub:         pub,
		priv:        priv,
		measure:     measure,
		pcrs:        map[int][]byte{0: measure[:], 1: measure[:], 2: measure[:]},
		hostData:    shared_crypto.SHA256([]byte("vg-fake-hostdata-" + label)),
		reportedTCB: milanGenoaTCB(0x04, 0x00, 0x1F, 0xE1), // a Milan at the floors of ADR 0033
	}
	chipFront := shared_crypto.SHA256Slice([]byte("vg-fake-chipid-" + label))
	chipBack := shared_crypto.SHA256Slice([]byte("vg-fake-chipid-extra-" + label))
	copy(fh.chipID[:32], chipFront)
	copy(fh.chipID[32:], chipBack)
	return fh
}

// signAttestation makes the envelope: fakeMagic, the length of the JSON, the
// JSON, and its Ed25519 signature. The first half of REPORT_DATA is
// SHA-256(nonce), as in a report a guest asks for.
func (fh *fakeHardware) signAttestation(format string, nonce []byte, userData []byte) []byte {
	att := fakeAttestation{
		Format:      format,
		Nonce:       append([]byte(nil), nonce...),
		Measurement: [32]byte(fh.measure),
		Timestamp:   time.Now().UnixNano(),
		UserData:    append([]byte(nil), userData...),
		PCRs:        fh.pcrs,
		ChipID:      fh.chipID,
		HostData:    fh.hostData,
		ReportedTCB: fh.reportedTCB,
	}
	rd := shared_crypto.SHA256(nonce)
	copy(att.ReportData[:], rd[:])

	body, err := json.Marshal(att)
	if err != nil {
		panic(fmt.Sprintf("fake: json marshal: %v", err))
	}
	sig, err := shared_crypto.Sign(fh.priv, body)
	if err != nil {
		panic(fmt.Sprintf("fake: sign: %v", err))
	}

	var buf bytes.Buffer
	buf.WriteString(fakeMagic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(body)))
	buf.Write(lenBuf[:])
	buf.Write(body)
	buf.Write(sig)
	return buf.Bytes()
}

// parseAttestation reverses signAttestation and checks the signature. The
// SEV-SNP fake parses with it.
func (fh *fakeHardware) parseAttestation(blob []byte) (*fakeAttestation, error) {
	if len(blob) < len(fakeMagic)+4+shared_crypto.Ed25519SignatureSize {
		return nil, fmt.Errorf("fake: blob too short (%d)", len(blob))
	}
	if string(blob[:len(fakeMagic)]) != fakeMagic {
		return nil, fmt.Errorf("fake: magic mismatch")
	}
	off := len(fakeMagic)
	bodyLen := binary.BigEndian.Uint32(blob[off : off+4])
	off += 4
	// Summed as uint64, so that a bodyLen near 2^32-1 does not wrap around
	// and pass the check (parseSimulated does the same).
	if uint64(len(blob)-off) < uint64(bodyLen)+uint64(shared_crypto.Ed25519SignatureSize) {
		return nil, fmt.Errorf("fake: truncated")
	}
	body := blob[off : off+int(bodyLen)]
	sig := blob[off+int(bodyLen):]
	if err := shared_crypto.Verify(fh.pub, body, sig); err != nil {
		return nil, fmt.Errorf("fake: signature invalid: %w", err)
	}
	var att fakeAttestation
	if err := json.Unmarshal(body, &att); err != nil {
		return nil, fmt.Errorf("fake: json unmarshal: %w", err)
	}
	return &att, nil
}

// =============================================================================
// AWS Nitro fake harness
// =============================================================================

// installAWSNitroFake puts a fake NSM in place for one test, and makes the
// fake KMS its sealers are given (fh.nitroKMS). It is called before the
// producer is made. It holds teeFakeMu until the test ends, and puts back what
// it replaced.
//
// The fake NSM signs real attestation documents with a synthetic chain
// (fh.nitro); the hardware's PCRs become 48-byte SHA-384 values, as on a
// Nitro Enclave, and fh.measure becomes PCR0. A verifier for this fake
// pins fh.nitro.rootDER.
func installAWSNitroFake(t testing.TB, fh *fakeHardware) {
	t.Helper()
	teeFakeMu.Lock()

	fh.nitro = newNitroTestChain(t, time.Now())
	fh.pcrs = map[int][]byte{0: nitroPCR(fh.label, 0), 1: nitroPCR(fh.label, 1), 2: nitroPCR(fh.label, 2)}
	fh.measure = Measurement(fh.pcrs[0])

	// Save originals.
	origOpenNSM := openNSMDevice
	origNSMRawCall := nsmRawCall

	// In place of /dev/nsm, any open file: the producer hands it to the
	// ioctl and does no more with it.
	openNSMDevice = func(_ string) (*os.File, error) {
		f, err := os.CreateTemp("", "vg-fake-nsm-*")
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = os.Remove(f.Name()) })
		return f, nil
	}
	// The fake NSM answers at the ioctl: the producer's request is encoded
	// and the answer decoded by the code a daemon runs (ADR 0036).
	nsmRawCall = func(_ *os.File, req []byte) ([]byte, error) {
		return fh.nitroNSMAnswer(t, req)
	}

	// Fake KMS: it keeps each data key with the encryption context it was
	// made under, and releases one only as KMS does for the key policy the
	// operator guide writes (ADR 0036) — to a Recipient whose document
	// verifies and whose PCR0 the policy admits.
	fh.nitroKMS = newFakeNitroKMS(t, fh)

	t.Cleanup(func() {
		openNSMDevice = origOpenNSM
		nsmRawCall = origNSMRawCall
		teeFakeMu.Unlock()
	})
}

// nitroNSMAnswer is the fake NSM device: it reads the request the
// producer encoded, signs a document with the synthetic chain over the
// fields it carried, and answers the way the NSM does.
func (fh *fakeHardware) nitroNSMAnswer(t testing.TB, req []byte) ([]byte, error) {
	it, err := cborDecode(req)
	if err != nil {
		return nil, fmt.Errorf("fake-nsm: the request is not CBOR: %w", err)
	}
	att, dup := it.mapLookup("Attestation")
	if att == nil || dup || att.kind != cborMap {
		return nsmAnswerError("InvalidOperation"), nil
	}
	field := func(name string) []byte {
		v, _ := att.mapLookup(name)
		if v == nil || v.kind == cborNull {
			return nil
		}
		return v.b
	}
	doc := fh.nitro.sign(t, nitroTestDoc{
		ModuleID:  "i-fake-" + fh.label,
		Timestamp: time.Now(),
		PCRs:      fh.pcrs,
		Nonce:     field("nonce"),
		UserData:  field("user_data"),
		PublicKey: field("public_key"),
	})
	var e cborEncoder
	e.mapping(1)
	e.text("Attestation")
	e.mapping(1)
	e.text("document")
	e.bytes(doc)
	return e.buf, nil
}

// nsmAnswerError is the NSM's Response::Error(code).
func nsmAnswerError(code string) []byte {
	var e cborEncoder
	e.mapping(1)
	e.text("Error")
	e.text(code)
	return e.buf
}

// =============================================================================
// GCP SEV-SNP fake harness
// =============================================================================

func installSEVSNPFake(t testing.TB, fh *fakeHardware) {
	t.Helper()
	teeFakeMu.Lock()

	origGuest := sevSNPGuestReport
	origParse := parseSEVSNPReport
	origAMD := amdKDSGetVCEKFor
	origChain := verifyAMDChain
	origReportSig := verifySEVReportSignature
	origDerivedKey := sevSNPDerivedKey
	origAEADSeal := sevAEADSeal
	origAEADOpen := sevAEADOpen

	// The guest answers with a signed envelope and the fields it carries; the
	// verifier gets the same fields back from the envelope through
	// parseSEVSNPReport below. The verifier refuses evidence shorter than a
	// report before it parses it, so the user data makes the envelope longer.
	sevSNPGuestReport = func(_ tsmReporter, nonce []byte, _ uint32) (*sevSNPReport, error) {
		raw := fh.signAttestation("sev-snp", nonce, make([]byte, sevReportLen))
		var meas [48]byte
		copy(meas[:32], fh.measure[:])
		var rd [64]byte
		rdHash := shared_crypto.SHA256(nonce)
		copy(rd[:], rdHash[:])
		return &sevSNPReport{
			Raw:         raw,
			Measurement: meas,
			HostData:    fh.hostData,
			ChipID:      fh.chipID,
			ReportedTCB: fh.reportedTCB,
			ReportData:  rd,
		}, nil
	}
	parseSEVSNPReport = func(raw []byte) (*sevSNPReport, error) {
		att, err := fh.parseAttestation(raw)
		if err != nil {
			return nil, err
		}
		var meas [48]byte
		copy(meas[:32], att.Measurement[:])
		return &sevSNPReport{
			Raw:           sevRawMilanAtFloors(), // the chip's bytes a fake has none of
			Measurement:   meas,
			HostData:      att.HostData,
			ChipID:        att.ChipID,
			ReportedTCB:   att.ReportedTCB,
			ReportData:    att.ReportData,
			SignatureAlgo: 1, // ECDSA P-384, signed by the (fake) VCEK
		}, nil
	}
	amdKDSGetVCEKFor = func(_ string, report *sevSNPReport) ([]byte, error) { return vcekOf(t, report), nil }
	verifyAMDChain = func(_ []byte, _ []byte) error { return nil }
	verifySEVReportSignature = func(report *sevSNPReport, _ []byte) error {
		// parseSEVSNPReport above has already checked the envelope's Ed25519
		// signature, and there is no ECDSA P-384 signature to check here.
		if report == nil || len(report.Raw) == 0 {
			return fmt.Errorf("fake-sev: missing raw report")
		}
		return nil
	}

	derivedKey := shared_crypto.SHA256Slice(append([]byte("fake-sev-derived-"), fh.measure[:]...))
	sevSNPDerivedKey = func(_ *os.File, _ Measurement, _ uint64) ([]byte, error) {
		out := make([]byte, len(derivedKey))
		copy(out, derivedKey)
		return out, nil
	}
	sevAEADSeal = func(key, plaintext, aad []byte) ([]byte, error) {
		nonce, ct, err := shared_crypto.Seal(key, plaintext, aad)
		if err != nil {
			return nil, err
		}
		return append(nonce, ct...), nil
	}
	sevAEADOpen = func(key, sealed, aad []byte) ([]byte, error) {
		if len(sealed) < shared_crypto.GCMNonceSize {
			return nil, shared_errors.Integrity(
				shared_errors.CodeSignatureInvalid,
				"fake-sev: truncated sealed",
				nil,
			)
		}
		return shared_crypto.Open(key, sealed[:shared_crypto.GCMNonceSize], sealed[shared_crypto.GCMNonceSize:], aad)
	}

	t.Cleanup(func() {
		sevSNPGuestReport = origGuest
		parseSEVSNPReport = origParse
		amdKDSGetVCEKFor = origAMD
		verifyAMDChain = origChain
		verifySEVReportSignature = origReportSig
		sevSNPDerivedKey = origDerivedKey
		sevAEADSeal = origAEADSeal
		sevAEADOpen = origAEADOpen
		teeFakeMu.Unlock()
	})
}

// fakeFileForSEV is an open file in the place of /dev/sev-guest, for a sealer
// whose derived key is a fake.
func fakeFileForSEV(t testing.TB) *os.File {
	t.Helper()
	f, err := os.CreateTemp("", "vg-fake-sev-guest-*")
	if err != nil {
		t.Fatalf("fake sev device: %v", err)
	}
	t.Cleanup(func() { _ = f.Close(); _ = os.Remove(f.Name()) })
	return f
}
