// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A policy is taken up by a machine whose certificates stand to its end, and
// by no other.
func TestPolicy_CheckPresented(t *testing.T) {
	ends := time.Date(2027, time.January, 24, 9, 0, 0, 0, time.UTC)
	p := Policy{Serial: 12, NotAfter: ends}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	until := func(name string, end time.Time) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: ends.AddDate(-1, 0, 0), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		must(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	join := func(parts ...[]byte) (all []byte) {
		for _, p := range parts {
			all = append(all, p...)
		}
		return all
	}
	other := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("no certificate")})
	dir := t.TempDir()
	good := filepath.Join(dir, "good.crt")
	must(t, os.WriteFile(good, until("server-1", ends.AddDate(1, 0, 0)), 0o600))
	for name, tc := range map[string]struct {
		file []byte
		want string
	}{
		"ends with the policy":           {until("server-2", ends), ""},
		"ends a second before it":        {until("server-2", ends.Add(-time.Second)), "the certificate of CN=server-2 ends at 2027-01-24T08:59:59Z, and policy serial 12 stands until 2027-01-24T09:00:00Z"},
		"another block before it":        {join(other, until("server-2", ends)), ""},
		"its authority ends before":      {join(until("server-2", ends), until("the authority", ends.AddDate(0, -1, 0))), "the certificate of CN=the authority ends at 2026-12-24T09:00:00Z"},
		"both stand":                     {join(until("server-2", ends), until("the authority", ends)), ""},
		"nothing in PEM":                 {[]byte("server-2"), "no certificate in PEM"},
		"no certificate among the PEM":   {other, "no certificate in PEM"},
		"a certificate that is not read": {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), "x509: "},
	} {
		file := filepath.Join(dir, "it.crt")
		must(t, os.WriteFile(file, tc.file, 0o600))
		err := p.CheckPresented(Presented{"http.tls.server_cert", good}, Presented{"genome.ring.transport.tls.client_cert", file})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), "genome.ring.transport.tls.client_cert "+file+": ") || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
	if err := p.CheckPresented(Presented{"http.tls.server_cert", filepath.Join(dir, "absent.crt")}); err == nil || !strings.Contains(err.Error(), "http.tls.server_cert: open ") {
		t.Errorf("a certificate that is not there: %v", err)
	}
	must(t, p.CheckPresented())
}
