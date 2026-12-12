// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fleettest gives the tests of the commands a policy with a fleet
// (ADR 0044): the policy their own fixtures make, with the fleet standing
// where its one standby stood.
package fleettest

import (
	"fmt"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// Of makes p, a policy with one standby, a policy with a fleet: three
// simulated servers in three places, each at an address and with a
// sentinel key of its own, pinned at the measurements the standby was
// pinned at, the ring starting on the first. It takes out of p what a
// policy with a fleet does not carry — the standby, the sentinel, the
// arming and the primary — and has it count the silence of a heartbeat if
// it did not. The custodians and everything else are p's own.
func Of(t testing.TB, p *failover.Policy) {
	t.Helper()
	measurements := append([]string{}, p.Standby.Measurements...)
	fleet := &failover.Fleet{Primary: 1}
	for i := 1; i <= failover.MinFleetServers; i++ {
		fleet.Servers = append(fleet.Servers, failover.FleetServer{
			Index:        uint32(i),
			Label:        fmt.Sprintf("server %d", i),
			Place:        fmt.Sprintf("cloud-%d", i),
			Kind:         string(tee.ProviderSimulated),
			Endpoint:     fmt.Sprintf("https://fleet-%d.example:8443", i),
			Measurements: measurements,
			Sentinel: failover.FleetSentinel{
				PublicKey:         key(t),
				Measurements:      measurements,
				AttestorPublicKey: key(t),
			},
		})
	}
	p.Fleet = fleet
	p.Standby, p.SentinelPublicKey, p.SentinelAlg, p.SentinelArming, p.Primary = failover.Standby{}, nil, "", "", nil
	if p.Triggers.HeartbeatTimeoutSeconds == 0 {
		p.Triggers.HeartbeatTimeoutSeconds = 30
	}
}

// key is an Ed25519 public key made for the test.
func key(t testing.TB) []byte {
	t.Helper()
	k, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().Bytes
}
