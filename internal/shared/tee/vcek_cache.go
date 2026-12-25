// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"os"
	"path/filepath"
	"sync"
)

// vcekCache keeps the certificates AMD gives for the keys of its chips: in
// memory, and in a directory where one is configured. Nothing in it is
// trusted: whoever takes a certificate from it verifies it against the
// pinned AMD chain.
//
// A certificate it does not hold is asked for with no lock held. A chip AMD
// is slow to answer for, or gives no certificate of, holds up the reports of
// no other chip; and whoever asks for one that is being asked for waits for
// that answer.
type vcekCache struct {
	dir string // "" keeps none on disk

	mu     sync.Mutex
	held   map[string][]byte
	asking map[string]*vcekAsking
}

// vcekAsking is a certificate being asked for: der and err are set once
// done is closed.
type vcekAsking struct {
	done chan struct{}
	der  []byte
	err  error
}

// certificate is the certificate of that name: from memory, then from the
// directory, then from ask, kept in both. The name says the chip and its
// TCB version, and the product where the maker's address does.
func (c *vcekCache) certificate(name string, ask func() ([]byte, error)) ([]byte, error) {
	c.mu.Lock()
	if der, ok := c.held[name]; ok {
		c.mu.Unlock()
		return der, nil
	}
	if a, ok := c.asking[name]; ok {
		c.mu.Unlock()
		<-a.done
		return a.der, a.err
	}
	a := &vcekAsking{done: make(chan struct{})}
	if c.asking == nil {
		c.held, c.asking = map[string][]byte{}, map[string]*vcekAsking{}
	}
	c.asking[name] = a
	c.mu.Unlock()

	a.der, a.err = c.fetch(name, ask)
	c.mu.Lock()
	if a.err == nil {
		c.held[name] = a.der
	}
	delete(c.asking, name)
	c.mu.Unlock()
	close(a.done)
	return a.der, a.err
}

// fetch is the certificate of that name from the directory, or from ask and
// into the directory.
func (c *vcekCache) fetch(name string, ask func() ([]byte, error)) ([]byte, error) {
	if c.dir == "" {
		return ask()
	}
	file := filepath.Join(c.dir, name+".der")
	if der, err := os.ReadFile(file); err == nil && len(der) > 0 {
		return der, nil
	}
	der, err := ask()
	if err != nil {
		return nil, err
	}
	// Best effort: a cache that cannot be written only costs a KDS round
	// trip next time.
	_ = writeFileAtomic(file, der)
	return der, nil
}
