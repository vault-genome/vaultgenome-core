// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// The sentinel asks a custodian at the endpoint the operator's policy
// names, and nowhere else: an answer that sends it to another address is
// no word and no lineage, and nothing is asked of that address. Followed,
// a redirect had the sentinel — on the primary, inside its network — make
// a request to whatever address the endpoint's server, or whoever answers
// in its place, chose.
func TestTheSentinelsClientFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		custodian := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, status)
		}))
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: custodian.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		client, err := (&sentinelCustodyFlags{ca: &ca}).client()
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := (sentinel.HTTPWords{Client: client}).Word(context.Background(), custodian.URL); err == nil || !strings.Contains(err.Error(), "answered HTTP") {
			t.Fatalf("a word asked of an endpoint that answers %d: %q, %v", status, raw, err)
		}
		if raw, err := (sentinel.HTTPLineage{Client: client}).Lineage(context.Background(), custodian.URL); err == nil || !strings.Contains(err.Error(), "answered HTTP") {
			t.Fatalf("a lineage asked of an endpoint that answers %d: %q, %v", status, raw, err)
		}
		custodian.Close()
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("the sentinel's client made %d requests to the address it was sent to", n)
	}
}
