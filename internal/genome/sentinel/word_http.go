// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
)

// CustodianClient is the client a sentinel asks its custodians with: TLS
// 1.3; the certificates of the custodians' endpoints held to the CA bundle
// caPEM, or to the system's roots when it is nil; the head of an answer
// waited for no longer than ten seconds; an idle connection let go of
// before the custodian's server lets go of it (internal/shared/idle); and
// no redirect followed — a custodian answers at the endpoint the
// operator's policy names, and an answer that sends the sentinel to
// another address is that answer, with its status, and no request to the
// other address. acpctl's sentinel and a fleet server's hand ask with it
// alike.
func CustodianClient(caPEM []byte) (*http.Client, error) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: idle.Asker}
	if caPEM != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("sentinel: the custodians' CA bundle holds no certificate")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// WordPath is where a custodian serves its word, under the endpoint the
// operator's policy gives for it.
const WordPath = "/v1/custody/word"

// HTTPWords asks custodians for their words over HTTP: GET
// <endpoint>/v1/custody/word. The word authenticates itself — the
// custodian's signature, its chip's report — so the request carries
// nothing, and the answer is believed for what it says and not for where
// it came from. The transport is the policy's rule for every endpoint
// (https, and plain http only to a loopback host): what it adds is that
// the path does not read which generations a custodian holds.
type HTTPWords struct {
	// Client makes the requests; http.DefaultClient when nil.
	Client *http.Client
}

// Word asks the custodian at endpoint for its word and returns the bytes
// as they came, at most a word's length.
func (h HTTPWords) Word(ctx context.Context, endpoint string) ([]byte, error) {
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	url := strings.TrimRight(endpoint, "/") + WordPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("sentinel: ask %s: %w", url, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sentinel: ask %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sentinel: %s answered HTTP %d", url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, escrow.MaxWordBytes+1))
	if err != nil {
		return nil, fmt.Errorf("sentinel: read the answer of %s: %w", url, err)
	}
	return raw, nil
}

// LineagePath is where a custodian serves the lineage of its set in force,
// under the endpoint the operator's policy gives for it.
const LineagePath = "/v1/custody/lineage"

// HTTPLineage asks custodians for the lineage of their sets over HTTP: GET
// <endpoint>/v1/custody/lineage. A lineage authenticates itself — every
// statement in it under its maker's signature and its TEE's report, held
// to the operator's policy by whoever reads it — so the request carries
// nothing, and the answer is believed for what it says and not for where it
// came from.
type HTTPLineage struct {
	// Client makes the requests; http.DefaultClient when nil.
	Client *http.Client
}

// Lineage asks the custodian at endpoint for the lineage of its set and
// returns the bytes as they came, at most a lineage's length and a byte.
func (h HTTPLineage) Lineage(ctx context.Context, endpoint string) ([]byte, error) {
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	url := strings.TrimRight(endpoint, "/") + LineagePath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("sentinel: ask %s: %w", url, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sentinel: ask %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sentinel: %s answered HTTP %d", url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxLineageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("sentinel: read the answer of %s: %w", url, err)
	}
	return raw, nil
}
