// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package chaintest keeps an audit log in memory: the log the programs keep
// (chain.PersistentChain), over a store whose events a test can edit as
// whoever may write the log's file can. Only tests import it.
package chaintest

import (
	"errors"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// ErrUnreadable is what a Store answers that is Unreadable.
var ErrUnreadable = errors.New("disk gone")

// Store is a chain.Persister in memory. It copies an event that comes in, as
// writing it to a file does, and hands out what it keeps: that a reader of the
// log gets a copy is the log's own doing.
type Store struct {
	Kept       []audit_event.AuditEvent
	Full       bool // Append refuses
	Unreadable bool // Load, Walk and At refuse
}

// New opens an empty log over a Store of its own.
func New() *chain.PersistentChain {
	c, err := chain.OpenPersistentChain(&Store{}, keys.NewInMemoryStore(shared_time.NewSystemClock()))
	if err != nil {
		panic(err)
	}
	return c
}

// Append implements chain.Persister.
func (s *Store) Append(evt audit_event.AuditEvent) error {
	if s.Full {
		return errors.New("disk full")
	}
	for _, b := range []*[]byte{&evt.PrevHash, &evt.Hash, &evt.Signature, &evt.Payload} {
		*b = append([]byte(nil), *b...)
	}
	s.Kept = append(s.Kept, evt)
	return nil
}

// Load implements chain.Persister.
func (s *Store) Load() ([]audit_event.AuditEvent, error) {
	if s.Unreadable {
		return nil, ErrUnreadable
	}
	return append([]audit_event.AuditEvent(nil), s.Kept...), nil
}

// Walk implements chain.Persister.
func (s *Store) Walk(fn func(idx int, evt audit_event.AuditEvent) error) error {
	if s.Unreadable {
		return ErrUnreadable
	}
	for i := range s.Kept {
		if err := fn(i, s.Kept[i]); err != nil {
			return err
		}
	}
	return nil
}

// At implements chain.Persister.
func (s *Store) At(idx int) (audit_event.AuditEvent, bool, error) {
	if s.Unreadable {
		return audit_event.AuditEvent{}, false, ErrUnreadable
	}
	if idx < 0 || idx >= len(s.Kept) {
		return audit_event.AuditEvent{}, false, nil
	}
	return s.Kept[idx], true, nil
}
