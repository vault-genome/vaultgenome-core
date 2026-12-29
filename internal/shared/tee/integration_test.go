// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// AWS Nitro and GCP SEV-SNP from end to end on the fake hardware of
// fake_hardware_test.go: a producer's evidence through its verifier, what the
// verifier refuses, and the sealer's round trip.

package tee

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// =============================================================================
// AWS Nitro
// =============================================================================

func TestIntegration_AWSNitro(t *testing.T) {
	fh := newFakeHardware(t, "aws-nitro-int")
	installAWSNitroFake(t, fh)

	mkProducer := func(t *testing.T) *AWSNitroProducer {
		t.Helper()
		p, err := NewAWSNitroProducer(AWSNitroProducerConfig{
			NSMDevicePath: "/fake/nsm",
			UserData:      []byte("integration-userdata"),
			pinnedRoots:   [][]byte{fh.nitro.rootDER},
		})
		require.NoError(t, err)
		return p
	}
	mkVerifier := func(t *testing.T, expected Measurement) *AWSNitroVerifier {
		t.Helper()
		v, err := NewAWSNitroVerifier(nil, expected, AWSNitroVerifierConfig{
			PinnedRoots: [][]byte{fh.nitro.rootDER},
		})
		require.NoError(t, err)
		return v
	}

	t.Run("FullCycle", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		require.Equal(t, fh.measure, p.Measurement())

		v := mkVerifier(t, fh.measure)

		nonce := bytes.Repeat([]byte{0xA1}, NonceMinBytes)
		ev, err := p.Quote(nonce)
		require.NoError(t, err)
		require.Greater(t, len(ev), 64)

		got, err := v.Verify(ev, nonce)
		require.NoError(t, err)
		require.Equal(t, fh.measure, got)
		require.Len(t, got, 48, "a Nitro PCR is SHA-384")

		report, err := AuditAWSNitroDocument(ev, [][]byte{fh.nitro.rootDER}, time.Time{})
		require.NoError(t, err)
		require.Equal(t, nonce, report.Nonce)
		require.Equal(t, []byte("integration-userdata"), report.UserData)
		require.Len(t, report.Chain, 5)
	})

	t.Run("ReplayRejected", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		v := mkVerifier(t, fh.measure)

		producerNonce := bytes.Repeat([]byte{0xB2}, NonceMinBytes)
		challengerNonce := bytes.Repeat([]byte{0xCC}, NonceMinBytes)
		ev, err := p.Quote(producerNonce)
		require.NoError(t, err)
		_, err = v.Verify(ev, challengerNonce)
		require.Error(t, err)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	})

	t.Run("TamperedEvidence", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		v := mkVerifier(t, fh.measure)

		nonce := bytes.Repeat([]byte{0xD3}, NonceMinBytes)
		ev, err := p.Quote(nonce)
		require.NoError(t, err)
		// Flip a byte in the signature trailer.
		tampered := append([]byte(nil), ev...)
		tampered[len(tampered)-1] ^= 0x01
		_, err = v.Verify(tampered, nonce)
		require.Error(t, err)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	})

	t.Run("WrongMeasurement", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		// Verifier expects a measurement that does NOT match the producer.
		other := MeasurementOf([]byte("other-workload"))
		v := mkVerifier(t, other)

		nonce := bytes.Repeat([]byte{0xE4}, NonceMinBytes)
		ev, err := p.Quote(nonce)
		require.NoError(t, err)
		_, err = v.Verify(ev, nonce)
		require.Error(t, err)
		require.Contains(t, err.Error(), "PCR")
	})

	t.Run("SealingAADBinding", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		s, err := NewAWSNitroSealer(AWSNitroSealerConfig{KeyARN: fakeNitroKeyARN, Measurement: p.Measurement(), Attest: p.attestRecipient, kms: fh.nitroKMS})
		require.NoError(t, err)
		pt := []byte("session-secret-payload")
		aad := []byte("session=alpha;component=Z")
		sealed, err := s.Seal(pt, aad)
		require.NoError(t, err)
		got, err := s.Unseal(sealed, aad)
		require.NoError(t, err)
		require.Equal(t, pt, got)

		// Another AAD is another encryption context: KMS does not decrypt.
		_, err = s.Unseal(sealed, []byte("session=beta"))
		require.Error(t, err)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
		require.True(t, strings.Contains(err.Error(), "as another secret"), err.Error())
	})

	t.Run("CloseIdempotent", func(t *testing.T) {
		p := mkProducer(t)
		require.NoError(t, p.Close())
		require.NoError(t, p.Close()) // second close is no-op
	})
}

// =============================================================================
// GCP SEV-SNP
// =============================================================================

func TestIntegration_GCPSEVSNP(t *testing.T) {
	fh := newFakeHardware(t, "gcp-sev-snp-int")
	installSEVSNPFake(t, fh)

	// MEASUREMENT is 48 bytes of SHA-384, carried whole (ADR 0007). The fake
	// fills the first 32 with fh.measure and leaves the rest zero.
	wantMeas := make(Measurement, 48)
	copy(wantMeas, fh.measure)

	mkProducer := func(t *testing.T) *GCPSEVProducer {
		t.Helper()
		// The adapter checks that the configfs-tsm directory exists; the
		// fake SEV guest answers the reports, so an empty directory will do.
		p, err := NewGCPSEVProducer(GCPSEVProducerConfig{
			TSMReportDir: t.TempDir(),
			VMPL:         0,
		})
		require.NoError(t, err)
		return p
	}
	mkVerifier := func(t *testing.T, expected Measurement) *GCPSEVVerifier {
		t.Helper()
		v, err := NewGCPSEVVerifier(nil, expected, GCPSEVVerifierConfig{
			AMDRootPEM:     amdFixtureChain(t, "Milan"),
			AMDKDSURL:      "https://fake.kdsintf.amd.com",
			MinReportedTCB: 50,
		})
		require.NoError(t, err)
		return v
	}

	t.Run("FullCycle", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		require.Equal(t, wantMeas, p.Measurement())

		v := mkVerifier(t, wantMeas)

		nonce := bytes.Repeat([]byte{0x41}, NonceMinBytes)
		ev, err := p.Quote(nonce)
		require.NoError(t, err)
		got, err := v.Verify(ev, nonce)
		require.NoError(t, err)
		require.Equal(t, wantMeas, got)
	})

	t.Run("ReportedTCBFloor", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		v, err := NewGCPSEVVerifier(nil, wantMeas, GCPSEVVerifierConfig{
			AMDRootPEM:     amdFixtureChain(t, "Milan"),
			AMDKDSURL:      "https://fake.kdsintf.amd.com",
			MinReportedTCB: milanGenoaTCB(0x05, 0x00, 0x1F, 0xE1), // one above the fake's Milan-at-the-floors TCB
		})
		require.NoError(t, err)
		ev, err := p.Quote(bytes.Repeat([]byte{0x42}, NonceMinBytes))
		require.NoError(t, err)
		_, err = v.Verify(ev, bytes.Repeat([]byte{0x42}, NonceMinBytes))
		require.Error(t, err)
		require.Contains(t, err.Error(), "ReportedTCB")
	})

	// A report that verifies cryptographically still says nothing about
	// confidentiality if the guest is debuggable, was quoted from another
	// privilege level, or was signed by a key this verifier did not check.
	t.Run("GuestPolicyAndProvenance", func(t *testing.T) {
		fakeParse := parseSEVSNPReport
		t.Cleanup(func() { parseSEVSNPReport = fakeParse })
		for name, tc := range map[string]struct {
			mutate func(*sevSNPReport)
			want   string
		}{
			"debug guest": {func(r *sevSNPReport) { r.Policy |= sevPolicyDebug }, "DEBUG"},
			"other VMPL":  {func(r *sevSNPReport) { r.VMPL = 2 }, "VMPL 2"},
			"VLEK-signed": {func(r *sevSNPReport) { r.SigningKey = 1 }, "by the VCEK"},
			"other algo":  {func(r *sevSNPReport) { r.SignatureAlgo = 2 }, "ECDSA P-384"},
		} {
			t.Run(name, func(t *testing.T) {
				parseSEVSNPReport = func(raw []byte) (*sevSNPReport, error) {
					r, err := fakeParse(raw)
					if err == nil {
						tc.mutate(r)
					}
					return r, err
				}
				defer func() { parseSEVSNPReport = fakeParse }()
				p := mkProducer(t)
				defer p.Close()
				v := mkVerifier(t, wantMeas)
				nonce := bytes.Repeat([]byte{0x44}, NonceMinBytes)
				ev, err := p.Quote(nonce)
				require.NoError(t, err)
				_, err = v.Verify(ev, nonce)
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.want)
			})
		}
	})

	t.Run("HostDataPolicy", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		// Pin acceptable HostData to a value the fake won't produce.
		bogus := [32]byte{0xDE, 0xAD, 0xBE, 0xEF}
		v, err := NewGCPSEVVerifier(nil, wantMeas, GCPSEVVerifierConfig{
			AMDRootPEM:         amdFixtureChain(t, "Milan"),
			AMDKDSURL:          "https://fake.kdsintf.amd.com",
			AcceptableHostData: [][32]byte{bogus},
		})
		require.NoError(t, err)
		ev, err := p.Quote(bytes.Repeat([]byte{0x43}, NonceMinBytes))
		require.NoError(t, err)
		_, err = v.Verify(ev, bytes.Repeat([]byte{0x43}, NonceMinBytes))
		require.Error(t, err)
		require.Contains(t, err.Error(), "HOST_DATA")
	})

	t.Run("SealingDerivedKey", func(t *testing.T) {
		p := mkProducer(t)
		defer p.Close()
		s := NewGCPSEVSealer(fakeFileForSEV(t), fh.measure, 0)
		pt := []byte("sev-snp-payload")
		aad := []byte("session=sev")
		sealed, err := s.Seal(pt, aad)
		require.NoError(t, err)
		got, err := s.Unseal(sealed, aad)
		require.NoError(t, err)
		require.Equal(t, pt, got)

		// AAD binding.
		_, err = s.Unseal(sealed, []byte("aad-mismatch"))
		require.Error(t, err)
		require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	})
}
