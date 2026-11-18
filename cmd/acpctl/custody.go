// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
)

// custodyFlags are the flags that name the custodians of a genome's key
// (ADR 0042), shared by `genome seal` and `sentinel watch`: the key is
// split into shares, one encapsulated to each custodian's escrow public
// key, and any --threshold of them give it back.
type custodyFlags struct {
	custodians repeatedFlag
	threshold  *int
}

func addCustodyFlags(fs *flag.FlagSet) *custodyFlags {
	f := &custodyFlags{}
	fs.Var(&f.custodians, "custodian-key", "A custodian's escrow public key (PEM): the key is split into shares, one encapsulated to each custodian (repeatable; the shares take the indices 1, 2, … in the order given)")
	f.threshold = fs.Int("threshold", 0, "With --custodian-key: how many custodians' shares give the key back (at least 2)")
	return f
}

// set reports whether custody was asked for at all.
func (f *custodyFlags) set() bool { return len(f.custodians) > 0 || *f.threshold != 0 }

// keys reads the custodians' escrow public keys in the order given, and
// holds them and the threshold to what a sharing needs.
func (f *custodyFlags) keys() ([]escrow.PublicKey, error) {
	if len(f.custodians) == 0 {
		return nil, errors.New("--threshold needs the custodians: pass --custodian-key for each")
	}
	if *f.threshold == 0 {
		return nil, errors.New("--custodian-key needs --threshold: how many custodians' shares give the key back")
	}
	pubs := make([]escrow.PublicKey, len(f.custodians))
	for i, path := range f.custodians {
		raw, err := os.ReadFile(path)
		if err == nil {
			pubs[i], err = escrow.ParsePublicPEM(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("--custodian-key %d: %w", i+1, err)
		}
	}
	if err := escrow.CheckCustodians(*f.threshold, pubs); err != nil {
		return nil, err
	}
	return pubs, nil
}
