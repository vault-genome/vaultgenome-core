// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/genome/copies"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// CopyChain is the chain a holder keeps a copy of (ADR 0044, decision 7):
// what the sentinel of a fleet server sealed in a turn of the ring, as
// this policy has it — under that sentinel's key, of that turn under this
// policy, each report held to the chip the policy pins for the server and
// to the measurements it pins for its sentinel; the bundles a failover
// under the policy may restore; asked of that server first, and of the
// other servers of the fleet in the order of their indices. Where the
// holder keeps the copy, and whether it takes the bundles, are its own to
// add (Chain.Dir, Chain.Bundles). Which server's chain a turn's is — its
// primary's — is the custodians' records' to say (ReadProgress).
func (p Policy) CopyChain(server uint32, turn uint64, anchors func(kind tee.Provider) *tee.VerifierSpec) (copies.Chain, error) {
	pin, err := p.sentinelOf(server)
	if err != nil {
		return copies.Chain{}, err
	}
	_, itsSentinel, err := p.FleetVerifiers(server, anchors)
	if err != nil {
		return copies.Chain{}, err
	}
	sources := []copies.Source{}
	for _, s := range p.Fleet.Servers {
		if s.Index == server {
			sources = append([]copies.Source{{Server: s.Index, Endpoint: s.Endpoint}}, sources...)
		} else {
			sources = append(sources, copies.Source{Server: s.Index, Endpoint: s.Endpoint})
		}
	}
	return copies.Chain{
		Server: server, Key: pin.Key,
		Turn: sentinel.RingTurn{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Turn: turn},
		Held: func(a copies.Attestable) error {
			m, err := a.Attested(itsSentinel)
			if err != nil {
				return err
			}
			if !pin.Allows(m) {
				return fmt.Errorf("failover: the report attests %x; policy serial %d pins fleet server %d's sentinel at %v", m, p.Serial, server, pin.Measurements)
			}
			return nil
		},
		Retention: p.Retention(),
		Sources:   sources,
	}, nil
}
