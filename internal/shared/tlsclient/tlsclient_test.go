// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tlsclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// pair is a self-signed certificate for name and its key, in PEM.
func pair(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

// A client presents its certificate, holds the server to the CA bundle it
// is given, names the server as it is told, and speaks TLS 1.3 and
// nothing older. A certificate and a key that are no pair, and a bundle
// with no certificate, make no client.
func TestBuild(t *testing.T) {
	cert, key := pair(t, "client")
	ca, _ := pair(t, "fleet-ca")
	_, other := pair(t, "other")
	c, err := Build(Config{CertPEM: cert, KeyPEM: key, CABundlePEM: ca, ServerName: "server-2.fleet"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Certificates) != 1 || c.RootCAs == nil || c.ServerName != "server-2.fleet" || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("the client's TLS: %+v", c)
	}
	if _, err := Build(Config{CertPEM: cert, KeyPEM: other, CABundlePEM: ca}); !errors.Is(err, ErrKeyPair) {
		t.Fatalf("a certificate with another's key: %v", err)
	}
	for name, bundle := range map[string][]byte{"no bundle": nil, "a bundle of no certificate": []byte("nothing")} {
		if _, err := Build(Config{CertPEM: cert, KeyPEM: key, CABundlePEM: bundle}); err == nil || errors.Is(err, ErrKeyPair) || !strings.Contains(err.Error(), "CA bundle") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
