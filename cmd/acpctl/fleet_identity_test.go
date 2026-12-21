// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// identityNaming is what a server of a hardware family prints of itself
// (`acp-bootstrap identity -fleet`): its TEE, what it attests, its
// sentinel's key, and the chip or the provider its reports name.
func identityNaming(t *testing.T, dir, name string, kind tee.Provider, chip, csp string) string {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	pemBytes, err := key.Public().PEM()
	require.NoError(t, err)
	raw, err := json.Marshal(sentinelIdentity{TEE: string(kind), MeasurementHex: strings.Repeat("ab", 48), SentinelPublicKeyPEM: string(pemBytes),
		SentinelSignatureSuite: "ed25519", ChipIDHex: chip, CSPID: csp})
	require.NoError(t, err)
	path := filepath.Join(dir, name+"-identity.json")
	require.NoError(t, os.WriteFile(path, raw, 0o644))
	return path
}

// A fleet entry pins the machine that printed its identity. The operator
// says chip= and csp= as before and is held to what the identity names: a
// chip it names is the one pinned, and no other; a provider it names is
// among those pinned. Where the identity names neither, the pin stands as
// the operator said it, under the policy's own checks.
func TestFleetServerFromFlag_IsHeldToTheMachineItsIdentityNames(t *testing.T) {
	dir := t.TempDir()
	chip, other := strings.Repeat("c1", 64), strings.Repeat("d2", 64)
	entry := func(identity, pin string) string {
		return "identity=" + identity + ",endpoint=https://server.example:8443,place=europe-west4,label=a server" + pin
	}

	gcp := identityNaming(t, dir, "gcp", tee.ProviderGCPSEVSNP, chip, "")
	s, err := fleetServerFromFlag(entry(gcp, ",chip="+strings.ToUpper(chip)))
	require.NoError(t, err)
	require.Equal(t, chip, s.Pin.ChipID)
	_, err = fleetServerFromFlag(entry(gcp, ",chip="+other))
	require.ErrorContains(t, err, "is not the chip")
	_, err = fleetServerFromFlag(entry(gcp, ""))
	require.ErrorContains(t, err, "pin the server to it: chip="+chip)

	const ohio, virginia = "cc-us-east-2.amazonaws.com", "cc-us-east-1.amazonaws.com"
	ec2 := identityNaming(t, dir, "ec2", tee.ProviderAWSSEVSNP, "", ohio)
	s, err = fleetServerFromFlag(entry(ec2, ",csp="+virginia+",csp="+ohio))
	require.NoError(t, err)
	require.Equal(t, []string{virginia, ohio}, s.Pin.CSPIDs)
	_, err = fleetServerFromFlag(entry(ec2, ",csp="+virginia))
	require.ErrorContains(t, err, "csp= does not name")
	_, err = fleetServerFromFlag(entry(ec2, ""))
	require.ErrorContains(t, err, "pin the server to it: csp="+ohio)

	bare := identityNaming(t, dir, "bare", tee.ProviderGCPSEVSNP, "", "")
	s, err = fleetServerFromFlag(entry(bare, ",chip="+other))
	require.NoError(t, err)
	require.Equal(t, other, s.Pin.ChipID)
}
