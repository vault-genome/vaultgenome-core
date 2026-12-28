// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// chipCertificates holds reports to the chips they name. The certificate of a
// chip's key, its VCEK, is asked of a cache and of AMD's service or a mirror of
// it, and none of them is trusted: a certificate is held to the chain of the
// chip's product line, to the report and to its dates.
type chipCertificates struct {
	chainPEM []byte // of every product line that is accepted (amd_cert_chain_path)
	kdsURL   string
	now      func() time.Time // nil means time.Now
	cache    vcekCache
}

// verify holds a report to the chip it names: the chip's key signed it, and AMD
// certified that key for that chip, at the TCB the report says. file is the name
// the certificate has in the cache's directory.
func (c *chipCertificates) verify(report *sevSNPReport, file string) error {
	product := sevProductName(report)
	chain, err := amdChainOf(c.chainPEM, product)
	if err != nil {
		return fmt.Errorf("AMD chain: %w", err)
	}
	clock := time.Now
	if c.now != nil {
		clock = c.now
	}
	now := clock()
	ask := func() ([]byte, error) { return amdKDSGetVCEKFor(c.kdsURL, report) }
	holds := func(vcek []byte) (*x509.Certificate, error) {
		if err := verifyAMDChain(vcek, chain); err != nil {
			return nil, fmt.Errorf("AMD chain (%s): %w", product, err)
		}
		return checkVCEK(vcek, report, now)
	}
	key := vcekKey{product, file}
	vcek, err := c.cache.certificate(key, now, ask, holds)
	if err != nil {
		return err
	}
	if err := verifySEVReportSignature(report, vcek.Raw); err != nil {
		return fmt.Errorf("report signature: %w", err)
	}
	c.cache.keep(key, vcek)
	return nil
}

// checkVCEK holds a chip's certificate to the report it is to verify: AMD issued
// it for the chip the report names, at the TCB the report says, and it is in its
// validity. The chain to AMD's root and the report's signature are checked by the
// caller.
func checkVCEK(vcek []byte, report *sevSNPReport, now time.Time) (*x509.Certificate, error) {
	cert, err := parseCert(vcek)
	if err != nil {
		return nil, fmt.Errorf("the VCEK does not parse: %w", err)
	}
	hwid, _ := amdExtension(cert, oidAMDHWID)
	if want := sevHWID(report); !bytes.Equal(hwid.Value, want) {
		return nil, fmt.Errorf("the VCEK is of the chip %x, the report names %x", hwid.Value, want)
	}
	if _, err := amdCertTCB(cert, "VCEK", report); err != nil {
		return nil, err
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, fmt.Errorf("the VCEK is valid from %s to %s; now is %s", cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return cert, nil
}

// vcekCache keeps the certificates of chips: in memory, and in a directory where
// one is configured. One is kept once a report has verified under it, so a
// forged report leaves nothing here.
//
// A certificate it does not hold is asked for with no lock held. A chip AMD
// is slow to answer for, or gives no certificate of, holds up the reports of
// no other chip; and whoever asks for one that is being asked for waits for
// that answer.
type vcekCache struct {
	dir string // "" keeps none on disk

	mu     sync.Mutex
	held   map[vcekKey]*x509.Certificate // until its validity ends
	asking map[vcekKey]*vcekAsking
}

// vcekKey names the certificate of a chip at a TCB version. The product is the
// one the report says of itself, which nobody has verified yet: a report that
// says another shares nothing with the chip's own.
type vcekKey struct {
	product string
	file    string // in the directory, without its .der
}

// vcekAsking is a certificate being asked for: cert and err are set once
// done is closed.
type vcekAsking struct {
	done chan struct{}
	cert *x509.Certificate
	err  error
}

// certificate is the certificate of that name: from memory, then from the
// directory, then from ask. holds verifies one that comes from the directory or
// from ask: one in the directory that does not hold is asked for anew.
func (c *vcekCache) certificate(key vcekKey, now time.Time, ask func() ([]byte, error), holds func([]byte) (*x509.Certificate, error)) (*x509.Certificate, error) {
	c.mu.Lock()
	if cert, ok := c.held[key]; ok && !now.After(cert.NotAfter) {
		c.mu.Unlock()
		return cert, nil
	}
	if a, ok := c.asking[key]; ok {
		c.mu.Unlock()
		<-a.done
		return a.cert, a.err
	}
	a := &vcekAsking{done: make(chan struct{})}
	if c.asking == nil {
		c.held, c.asking = map[vcekKey]*x509.Certificate{}, map[vcekKey]*vcekAsking{}
	}
	c.asking[key] = a
	c.mu.Unlock()

	a.cert, a.err = c.fetch(key, ask, holds)
	c.mu.Lock()
	delete(c.asking, key)
	c.mu.Unlock()
	close(a.done)
	return a.cert, a.err
}

// besides is why a document could not be had from its vendor, and, where one is
// kept at path, why that was not taken in its place: it does not hold, or this
// process may not read it. Nothing is said of one that is not there. What it
// adds is for this host alone: whoever is refused is not told of it
// (shared_errors.ForPeer).
func besides(answer error, path string, kept error) error {
	if kept == nil || errors.Is(kept, fs.ErrNotExist) {
		return answer
	}
	return shared_errors.Aside(answer, fmt.Sprintf("; and the one in %s is not taken: %v", path, kept))
}

// fetch is the certificate of that name from the directory, or from ask.
func (c *vcekCache) fetch(key vcekKey, ask func() ([]byte, error), holds func([]byte) (*x509.Certificate, error)) (*x509.Certificate, error) {
	var kept error // why the one in the directory is not taken
	if c.dir != "" {
		der, err := os.ReadFile(c.path(key))
		if err == nil {
			var cert *x509.Certificate
			if cert, err = holds(der); err == nil {
				return cert, nil
			}
		}
		kept = err
	}
	der, err := ask()
	if err != nil {
		return nil, fmt.Errorf("fetch VCEK: %w", besides(err, c.path(key), kept))
	}
	return holds(der)
}

// keep holds a certificate from now on, in memory and in the directory.
func (c *vcekCache) keep(key vcekKey, cert *x509.Certificate) {
	c.mu.Lock()
	known := c.held[key] == cert
	c.held[key] = cert
	c.mu.Unlock()
	if known || c.dir == "" {
		return
	}
	if der, err := os.ReadFile(c.path(key)); err == nil && bytes.Equal(der, cert.Raw) {
		return
	}
	// Best effort: a cache that cannot be written only costs a KDS round
	// trip next time.
	_ = writeFileAtomic(c.path(key), cert.Raw)
}

func (c *vcekCache) path(key vcekKey) string {
	return filepath.Join(c.dir, key.file+".der")
}
