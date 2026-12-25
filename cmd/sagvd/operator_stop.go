// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// operatorStop reads the operator's stop list as it stands each time it is
// asked, so the operator stops this host's releases by writing a new list. A
// list with a serial older than one it has given is refused: an operator
// stop cannot be rolled back by restoring an old file.
type operatorStop struct {
	cfg OperatorStopConfig
	pol kms.SignaturePolicy

	// mu is held from the reading of the file until its serial is the
	// highest given: a list read before a newer one was put in its place
	// is given before it, and is no list put back.
	mu      sync.Mutex
	highest uint64
}

// openOperatorStop reads and verifies the list once: nothing starts on a
// list it cannot verify.
func openOperatorStop(cfg OperatorStopConfig, pol kms.SignaturePolicy) (*operatorStop, error) {
	first, err := loadOperatorStop(cfg, pol)
	if err != nil {
		return nil, fmt.Errorf("sagvd: operator_stop: %w", err)
	}
	return &operatorStop{cfg: cfg, pol: pol, highest: first.Serial}, nil
}

// read is the list in force, and its bytes as the operator signed them.
func (s *operatorStop) read() (revocation.List, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, raw, err := readOperatorStop(s.cfg, s.pol)
	if err != nil {
		return revocation.List{}, nil, err
	}
	if list.Serial < s.highest {
		return revocation.List{}, nil, fmt.Errorf("revocation: list serial %d is older than serial %d already consulted (rollback refused)", list.Serial, s.highest)
	}
	s.highest = list.Serial
	return list, raw, nil
}

// verify is a list the operator signed, held to the key this host goes by.
// It is not in force until it is where read reads it.
func (s *operatorStop) verify(raw []byte) (revocation.List, error) {
	pub, err := operatorKey(s.cfg, s.pol)
	if err != nil {
		return revocation.List{}, err
	}
	return revocation.Parse(raw, pub, s.cfg.KeyID)
}

// list is read as a trust.StopListSource.
func (s *operatorStop) list() (revocation.List, error) {
	l, _, err := s.read()
	return l, err
}

// newOperatorStopSource is the source of a stop list for what asks at every
// trust admission, and the serial it starts from.
func newOperatorStopSource(cfg OperatorStopConfig, pol kms.SignaturePolicy) (trust.StopListSource, uint64, error) {
	s, err := openOperatorStop(cfg, pol)
	if err != nil {
		return nil, 0, err
	}
	return s.list, s.highest, nil
}
