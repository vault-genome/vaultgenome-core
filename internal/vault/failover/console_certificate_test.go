// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A console that calls a machine of a fleet's custody goes by the key the
// policy names for that machine: a listener that shows a certificate the
// machine issued is the machine's, and nobody else's is, whatever they show.
func TestConsoleCertificate_AConsoleKnowsTheMachineByItsKey(t *testing.T) {
	r := newRing(t)
	r.provideReserve(1)
	const name = "console.example"
	two, three, spare := r.pol.Custody.Custodians[1], r.pol.Custody.Custodians[2], r.pol.Custody.Reserve[0]
	// call is a console's call to the machine with that signing key ID, by
	// the clock of the person's computer, answered by a listener that shows a
	// certificate for its key.
	call := func(called Custodian, clock time.Time, key ed25519.PrivateKey, chain ...[]byte) error {
		t.Helper()
		issuer, err := r.pol.ConsoleIssuer(called.SigningKeyID)
		must(t, err)
		here, there := net.Pipe()
		defer func() { _ = here.Close(); _ = there.Close() }()
		go func() {
			_ = tls.Server(there, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}, MinVersion: tls.VersionTLS13}).Handshake()
		}()
		return tls.Client(here, &tls.Config{RootCAs: issuer, ServerName: name, MinVersion: tls.VersionTLS13, Time: func() time.Time { return clock }}).Handshake()
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	issued := func(name string, me Custodian, sign func([]byte) ([]byte, error)) []byte {
		t.Helper()
		der, err := ConsoleCertificate(name, public, me, sign)
		must(t, err)
		return der
	}
	for _, m := range []struct {
		named Custodian
		by    *custodian
	}{{two, r.custodians[1]}, {spare, r.reserve[0]}} {
		der := issued(name, m.named, signsWith(m.by))
		// A computer whose clock lost its battery, and one far ahead.
		for _, clock := range []time.Time{t0, time.Unix(0, 0), t0.AddDate(100, 0, 0)} {
			if err := call(m.named, clock, key, der); err != nil {
				t.Errorf("%s, by a clock at %s: %v", m.named.SigningKeyID, clock, err)
			}
		}
	}

	own := &x509.Certificate{DNSNames: []string{name}, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}
	selfSigned, err := x509.CreateCertificate(rand.Reader, own, own, public, key)
	must(t, err)
	inItsName := two
	inItsName.SigningPublicKey = three.SigningPublicKey
	// The machine issues the certificates of its listeners, and has nobody
	// else issue any.
	signer, err := crypto.CertificateSigner(two.SigningKey(), r.signsAs(2))
	must(t, err)
	machine, err := two.consoleIssuer()
	must(t, err)
	theirs, theirKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	between := &x509.Certificate{Subject: pkix.Name{CommonName: "between"}, NotBefore: own.NotBefore, NotAfter: own.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	made, err := x509.CreateCertificate(rand.Reader, between, machine, theirs, signer)
	must(t, err)
	byThem, err := x509.CreateCertificate(rand.Reader, own, between, public, theirKey)
	must(t, err)
	for who, chain := range map[string][][]byte{
		"whoever stands between, with a certificate of their own": {selfSigned},
		"another custodian":                      {issued(name, three, signsWith(r.custodians[2]))},
		"another custodian, in this one's name":  {issued(name, inItsName, signsWith(r.custodians[2]))},
		"another listener of this one's":         {issued("another.example", two, r.signsAs(2))},
		"one whose certificate has been changed": {altered(issued(name, two, r.signsAs(2)))},
		"one that another issued in its stead":   {byThem, made},
	} {
		var refused *tls.CertificateVerificationError
		if err := call(two, t0, key, chain...); !errors.As(err, &refused) {
			t.Errorf("%s is taken for %s: %v", who, two.SigningKeyID, err)
		}
	}
	// A certificate is of no use without the key it is for.
	_, stolen, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	if err := call(two, t0, stolen, issued(name, two, r.signsAs(2))); err == nil {
		t.Error("a certificate shown without its key is taken")
	}
}

func altered(der []byte) []byte {
	der = append([]byte{}, der...)
	der[len(der)-1] ^= 1
	return der
}

// Whom a console may call is the policy's to say, and a certificate is issued
// under the machine's own key or not at all.
func TestConsoleCertificate_Refusals(t *testing.T) {
	r := newRing(t)
	two := r.pol.Custody.Custodians[1]
	public, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	nameless := two
	nameless.SigningPublicKey = nil
	for name, tc := range map[string]struct {
		me   Custodian
		sign func([]byte) ([]byte, error)
		want string
	}{
		"with nothing to sign it":       {two, nil, "no key to issue a certificate under"},
		"under a key that is gone":      {two, func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }, "the key is gone"},
		"under another custodian's key": {two, r.signsAs(3), "signature returned by signer is invalid"},
		"by a machine with no key":      {nameless, r.signsAs(2), "the signing key of " + two.SigningKeyID},
	} {
		if der, err := ConsoleCertificate("console.example", public, tc.me, tc.sign); err == nil || der != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %x, %v; want %q", name, der, err, tc.want)
		}
	}
	if _, err := r.pol.ConsoleIssuer("someone-else"); err == nil || !strings.Contains(err.Error(), `names no machine that signs under "someone-else"`) {
		t.Errorf("a machine the policy has not: %v", err)
	}
	if _, err := newQuorum(t).pol.ConsoleIssuer(two.SigningKeyID); err == nil || !strings.Contains(err.Error(), "names no fleet") {
		t.Errorf("under a policy with no fleet: %v", err)
	}
}
