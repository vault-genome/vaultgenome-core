// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
)

// A custodian's word is asked for at its endpoint and taken as it comes,
// no longer than a word may be.
func TestHTTPWordsAsksAtTheEndpoint(t *testing.T) {
	answer := []byte(`{"schema":"vault-genome/custody-word/v1"}`)
	status := http.StatusOK
	var asked, accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, accept = r.Method+" "+r.URL.Path, r.Header.Get("Accept")
		w.WriteHeader(status)
		_, _ = w.Write(answer)
	}))
	defer srv.Close()

	for _, endpoint := range []string{srv.URL, srv.URL + "/"} {
		got, err := HTTPWords{}.Word(context.Background(), endpoint)
		must(t, err)
		if string(got) != string(answer) || asked != "GET "+WordPath || accept != "application/json" {
			t.Fatalf("asked %q (accept %q), got %s", asked, accept, got)
		}
	}
	got, err := HTTPWords{Client: srv.Client()}.Word(context.Background(), srv.URL)
	must(t, err)
	if string(got) != string(answer) {
		t.Fatalf("with a client of its own: %s", got)
	}

	// An answer longer than a word comes cut one byte past the bound: the
	// sentinel refuses it by its length.
	answer = []byte(strings.Repeat("w", escrow.MaxWordBytes+100))
	got, err = HTTPWords{}.Word(context.Background(), srv.URL)
	must(t, err)
	if len(got) != escrow.MaxWordBytes+1 {
		t.Fatalf("a long answer came as %d bytes", len(got))
	}

	status = http.StatusNotFound
	if _, err := (HTTPWords{}).Word(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "answered HTTP 404") {
		t.Fatalf("a custodian with no word: %v", err)
	}
	if _, err := (HTTPWords{}).Word(context.Background(), "http://127.0.0.1:1"); err == nil {
		t.Fatal("a custodian that is not there answered")
	}
	if _, err := (HTTPWords{}).Word(context.Background(), "http://custodian\x7f"); err == nil {
		t.Fatal("an endpoint that is no address was asked")
	}
	// An answer that breaks off.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("half"))
	}))
	defer srv2.Close()
	if _, err := (HTTPWords{}).Word(context.Background(), srv2.URL); err == nil || !strings.Contains(err.Error(), "read the answer") {
		t.Fatalf("an answer that broke off: %v", err)
	}
}

// The lineage of a custodian's set is asked for at its endpoint and taken
// as it comes, no longer than a lineage may be.
func TestHTTPLineageAsksAtTheEndpoint(t *testing.T) {
	answer := []byte(`{"schema":"vault-genome/custody-lineage/v1","steps":[]}`)
	status := http.StatusOK
	var asked, accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, accept = r.Method+" "+r.URL.Path, r.Header.Get("Accept")
		w.WriteHeader(status)
		_, _ = w.Write(answer)
	}))
	defer srv.Close()

	for _, endpoint := range []string{srv.URL, srv.URL + "/"} {
		got, err := HTTPLineage{}.Lineage(context.Background(), endpoint)
		must(t, err)
		if string(got) != string(answer) || asked != "GET "+LineagePath || accept != "application/json" {
			t.Fatalf("asked %q (accept %q), got %s", asked, accept, got)
		}
	}
	got, err := HTTPLineage{Client: srv.Client()}.Lineage(context.Background(), srv.URL)
	must(t, err)
	if string(got) != string(answer) {
		t.Fatalf("with a client of its own: %s", got)
	}

	// An answer longer than a lineage comes cut one byte past the bound: the
	// sentinel refuses it by its length.
	answer = []byte(strings.Repeat("l", MaxLineageBytes+100))
	got, err = HTTPLineage{}.Lineage(context.Background(), srv.URL)
	must(t, err)
	if len(got) != MaxLineageBytes+1 {
		t.Fatalf("a long answer came as %d bytes", len(got))
	}

	status = http.StatusNotFound
	if _, err := (HTTPLineage{}).Lineage(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "answered HTTP 404") {
		t.Fatalf("a custodian with no lineage: %v", err)
	}
	if _, err := (HTTPLineage{}).Lineage(context.Background(), "http://127.0.0.1:1"); err == nil {
		t.Fatal("a custodian that is not there answered")
	}
	if _, err := (HTTPLineage{}).Lineage(context.Background(), "http://custodian\x7f"); err == nil {
		t.Fatal("an endpoint that is no address was asked")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("half"))
	}))
	defer srv2.Close()
	if _, err := (HTTPLineage{}).Lineage(context.Background(), srv2.URL); err == nil || !strings.Contains(err.Error(), "read the answer") {
		t.Fatalf("an answer that broke off: %v", err)
	}
}
