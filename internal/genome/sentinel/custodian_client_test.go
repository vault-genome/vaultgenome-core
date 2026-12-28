// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The client a sentinel asks its custodians with holds their certificates
// to the CA bundle it is given — or to the system's roots, which know no
// test CA —, speaks TLS 1.3 alone, and follows no redirect: the answer
// that sends it elsewhere is the answer. A bundle with no certificate is
// no bundle.
func TestCustodianClient(t *testing.T) {
	asked := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Path == "/elsewhere" {
			http.Redirect(w, r, "https://attacker.example/v1/custody/word", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("a word"))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	client, err := CustodianClient(ca)
	must(t, err)
	raw, err := HTTPWords{Client: client}.Word(context.Background(), srv.URL)
	if err != nil || string(raw) != "a word" {
		t.Fatalf("the custodian's word under its CA: %q, %v", raw, err)
	}
	resp, err := client.Get(srv.URL + "/elsewhere")
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || asked != 2 {
		t.Fatalf("a redirect: %d, asked %d times", resp.StatusCode, asked)
	}

	roots, err := CustodianClient(nil)
	must(t, err)
	if _, err := (HTTPWords{Client: roots}).Word(context.Background(), srv.URL); err == nil {
		t.Fatal("a test CA's certificate taken under the system's roots")
	}
	if _, err := CustodianClient([]byte("no certificate")); err == nil || !strings.Contains(err.Error(), "holds no certificate") {
		t.Fatalf("a bundle with no certificate: %v", err)
	}

	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("a word")) }))
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	t.Cleanup(old.Close)
	oldCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: old.Certificate().Raw})
	c12, err := CustodianClient(oldCA)
	must(t, err)
	if _, err := (HTTPWords{Client: c12}).Word(context.Background(), old.URL); err == nil {
		t.Fatal("a custodian that speaks TLS 1.2 was asked")
	}
}
