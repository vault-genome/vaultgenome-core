// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tlsclient assembles the TLS a daemon of this system dials
// another with: a client certificate it presents, the CA bundle it holds
// the other's certificate to, and TLS 1.3, which acp-bootstrap accepts and
// nothing older. Where the files come from — and a key sealed to the host
// (ADR 0023) — is the daemon's to read; this is what it makes of them.
package tlsclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrKeyPair is the error of a client certificate and key that do not
// make a pair; any other error of Build is the CA bundle's.
var ErrKeyPair = errors.New("tlsclient: the client certificate and its key")

// Config is the client certificate and its key in PEM, the CA bundle in
// PEM, and the name the server's certificate carries when it is not the
// host of the URL dialled (a server reached by IP whose certificate names
// it otherwise; empty: the URL's host).
type Config struct {
	CertPEM, KeyPEM, CABundlePEM []byte
	ServerName                   string
}

// Build is the TLS of a client dialling under c.
func Build(c Config) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyPair, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.CABundlePEM) {
		return nil, errors.New("tlsclient: the CA bundle contained no valid PEM certificates")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
		ServerName:   c.ServerName,
		MinVersion:   tls.VersionTLS13, // acp-bootstrap accepts nothing older
	}, nil
}
