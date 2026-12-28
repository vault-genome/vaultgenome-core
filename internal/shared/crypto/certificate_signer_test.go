// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crypto

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A certificate issued under a key of each suite verifies under that key as
// the standard library checks one, and under no other key of the suite.
func TestCertificateSigner_IssuesUnderEverySuite(t *testing.T) {
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "an issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true}
	issue := func(k *SigningKey) *x509.Certificate {
		t.Helper()
		signer, err := CertificateSigner(k.Public(), k.Sign)
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	for _, suite := range Suites() {
		t.Run(string(suite), func(t *testing.T) {
			if err := suite.Available(); err != nil {
				t.Skipf("%s is unavailable in this build's mode: %v", suite, err)
			}
			key, err := GenerateSigningKey(suite, nil)
			require.NoError(t, err)
			other, err := GenerateSigningKey(suite, nil)
			require.NoError(t, err)
			cert := issue(key)
			require.NoError(t, cert.CheckSignatureFrom(cert))
			require.Error(t, cert.CheckSignatureFrom(issue(other)))

			signer, err := CertificateSigner(key.Public(), other.Sign)
			require.NoError(t, err)
			_, err = x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
			require.ErrorContains(t, err, "signature returned by signer is invalid", "a key that is not the one named")
		})
	}
}

func TestCertificateSigner_Refusals(t *testing.T) {
	key, err := GenerateSigningKey(SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	_, err = CertificateSigner(key.Public(), nil)
	require.ErrorContains(t, err, "no key to issue a certificate under")
	_, err = CertificateSigner(SuitePublicKey{Suite: SuiteEd25519, Bytes: []byte{1}}, key.Sign)
	require.Error(t, err)

	signer, err := CertificateSigner(key.Public(), key.Sign)
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, make([]byte, 48), nil)
	require.ErrorContains(t, err, "no digest of one")
	gone := errors.New("the key is gone")
	signer, err = CertificateSigner(key.Public(), func([]byte) ([]byte, error) { return nil, gone })
	require.NoError(t, err)
	_, err = signer.SignMessage(rand.Reader, []byte("a message"), nil)
	require.ErrorIs(t, err, gone)
	signer, err = CertificateSigner(key.Public(), func([]byte) ([]byte, error) { return make([]byte, 95), nil })
	require.NoError(t, err)
	_, err = signer.SignMessage(rand.Reader, []byte("a message"), nil)
	require.ErrorContains(t, err, "signature length wrong")
}
