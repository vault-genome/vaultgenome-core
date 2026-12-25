// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A machine that keeps a fleet's keys issues the certificate of its console's
// listener itself, under the signing key the operator's policy names for it
// (ADR 0046). A person's console that holds the policy goes by that key, and
// by no list of authorities: whoever stands between the two has no
// certificate of that issuer, and the connection does not come about. So
// nothing — a question, an invitation's code or a stop — is sent to anyone
// else.

// ConsoleCertificate is the certificate, in DER, that machine me issues for
// the key of its console's listener, under the listener's name. It is signed
// under me's signing key, which signs through sign.
//
// It names no term (RFC 5280, section 4.1.2.5): the clock of a person's
// computer may be far off, and the key it is for lives no longer than the
// process that listens.
func ConsoleCertificate(name string, listener ed25519.PublicKey, me Custodian, sign func(msg []byte) ([]byte, error)) ([]byte, error) {
	issuer, err := me.consoleIssuer()
	if err != nil {
		return nil, err
	}
	signer, err := crypto.CertificateSigner(me.SigningKey(), sign)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Unix(0, 0), NotAfter: noEnd,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer, listener, signer)
	if err != nil {
		return nil, fmt.Errorf("failover: issue the certificate of a console's listener: %w", err)
	}
	return der, nil
}

// noEnd is how a certificate says that it has no last day.
var noEnd = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// ConsoleIssuer is what a person's console goes by when it calls the machine
// of p's custody with that signing key ID: the certificates that machine
// issued, and no other's.
func (p Policy) ConsoleIssuer(signingKeyID string) (*x509.CertPool, error) {
	m, err := p.custodyMachine(signingKeyID)
	if err != nil {
		return nil, err
	}
	issuer, err := m.consoleIssuer()
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	return pool, nil
}

// consoleIssuer is the machine as the issuer of its certificate: a name and a
// key, which is all that a trust anchor is (RFC 5280, section 6.1.1). It has
// no signature, because nobody vouches for it here but the policy that names
// the key.
func (m Custodian) consoleIssuer() (*x509.Certificate, error) {
	key := m.SigningKey()
	public, err := key.Standard()
	if err != nil {
		return nil, fmt.Errorf("failover: the signing key of %s: %w", m.SigningKeyID, err)
	}
	subject := pkix.Name{CommonName: m.SigningKeyID}
	name, err := asn1.Marshal(subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("failover: the name of %s: %w", m.SigningKeyID, err)
	}
	return &x509.Certificate{
		Version: 3, Subject: subject, RawSubject: name,
		PublicKey: public, PublicKeyAlgorithm: map[crypto.SignatureSuite]x509.PublicKeyAlgorithm{
			crypto.SuiteEd25519: x509.Ed25519, crypto.SuiteECDSAP384SHA384: x509.ECDSA, crypto.SuiteMLDSA87: x509.MLDSA}[key.Suite],
		NotAfter: noEnd, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
	}, nil
}
