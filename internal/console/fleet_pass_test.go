// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// addressed is where each machine of the ring's custody answers a console.
func addressed(r *fleettest.Ring) map[string]string {
	at := map[string]string{}
	for i, m := range r.Custody {
		at[m.SigningKeyID] = fmt.Sprintf("custody-%d.example:9443", i+1)
	}
	return at
}

func passOf(t *testing.T, r *fleettest.Ring) FleetPass {
	t.Helper()
	p, err := NewFleetPass(r.Raw, r.Operator.Public(), fleettest.OperatorKeyID, addressed(r))
	require.NoError(t, err)
	return p
}

// A pass is written on the operator's computer and read on a person's: the
// policy in it is the one the operator signed, and it says where every
// machine that keeps the fleet's keys answers, the reserve after the
// custodians.
func TestFleetPass_IsReadAsItWasMade(t *testing.T) {
	r := fleettest.NewRing(t, 5)
	made := passOf(t, r)
	raw, err := json.MarshalIndent(made, "", "  ")
	require.NoError(t, err)
	require.True(t, IsFleetPass(raw))
	read, err := ParseFleetPass(append(raw, '\n'))
	require.NoError(t, err)
	require.Equal(t, r.Policy.Digest(), read.Policy().Digest())
	require.Equal(t, r.Operator.Public(), read.Operator())
	require.Equal(t, made.Machines, read.Machines)
	require.Equal(t, []FleetMachine{{SigningKeyID: "custodian-1", Address: "custody-1.example:9443"}, {SigningKeyID: "custodian-2", Address: "custody-2.example:9443"},
		{SigningKeyID: "custodian-3", Address: "custody-3.example:9443"}, {SigningKeyID: "reserve-1", Address: "custody-4.example:9443"}}, read.Machines)

	for _, other := range []string{"", "a photograph", `{"schema":"` + PassSchema + `"}`, `[]`} {
		require.False(t, IsFleetPass([]byte(other)), "%q", other)
	}
}

// A pass is taken as a whole or not at all: under the operator's key it
// names, with the policy as it was signed, and with every machine of that
// policy's custody where the policy has it.
func TestParseFleetPass_Refusals(t *testing.T) {
	r, other := fleettest.NewRing(t, 3), fleettest.NewRing(t, 3)
	otherKey, err := crypto.PublicKeyPEM(crypto.PublicKey(other.Operator.Public().Bytes))
	require.NoError(t, err)
	whole := func() map[string]any {
		raw, err := json.Marshal(passOf(t, r))
		require.NoError(t, err)
		var d map[string]any
		require.NoError(t, json.Unmarshal(raw, &d))
		return d
	}
	machine := func(d map[string]any, i int) map[string]any { return d["machines"].([]any)[i].(map[string]any) }
	for name, tc := range map[string]struct {
		edit func(d map[string]any)
		want string
	}{
		"of another schema":         {func(d map[string]any) { d["schema"] = PassSchema }, "schema"},
		"with a field it has not":   {func(d map[string]any) { d["note"] = "trust me" }, "unknown field"},
		"with no operator's key":    {func(d map[string]any) { d["operator_public_key_pem"] = "" }, "the operator's key"},
		"under another's key":       {func(d map[string]any) { d["operator_public_key_pem"] = string(otherKey) }, "does not verify"},
		"under a key of that name":  {func(d map[string]any) { d["operator_key_id"] = "somebody" }, "is signed by"},
		"with no policy":            {func(d map[string]any) { delete(d, "policy") }, "its policy"},
		"with the policy changed":   {func(d map[string]any) { d["policy"].(map[string]any)["serial"] = 8 }, "does not verify"},
		"with a machine left out":   {func(d map[string]any) { d["machines"] = d["machines"].([]any)[:3] }, "it names 3 machines; policy serial 7 has 4"},
		"with a machine of its own": {func(d map[string]any) { machine(d, 3)["signing_key_id"] = "stranger" }, `its machine 4 is "stranger"`},
		"with a machine misplaced":  {func(d map[string]any) { machine(d, 0)["signing_key_id"] = "custodian-2" }, `its machine 1 is "custodian-2"`},
		"with no address":           {func(d map[string]any) { delete(machine(d, 1), "address") }, "the address of custodian-2"},
		"with a path for a host":    {func(d map[string]any) { machine(d, 1)["address"] = "custody-2.example:9443/v1" }, "is not a host and a port"},
		"with an address of two":    {func(d map[string]any) { machine(d, 1)["address"] = "custody-1.example:9443" }, "custodian-1 and custodian-2 are named at one address"},
	} {
		t.Run(name, func(t *testing.T) {
			d := whole()
			tc.edit(d)
			raw, err := json.Marshal(d)
			require.NoError(t, err)
			_, err = ParseFleetPass(raw)
			require.ErrorIs(t, err, ErrNotAPass)
			require.ErrorContains(t, err, tc.want)
		})
	}
	raw, err := json.Marshal(whole())
	require.NoError(t, err)
	_, err = ParseFleetPass(raw)
	require.NoError(t, err, "as it was made")
	for want, raw := range map[string][]byte{
		"something follows it": append(bytes.Clone(raw), '{'),
		"is at most":           append(bytes.Clone(raw), bytes.Repeat([]byte(" "), MaxFleetPassBytes)...),
		"not a pass file":      []byte("a photograph"),
	} {
		_, err = ParseFleetPass(raw)
		require.ErrorIs(t, err, ErrNotAPass)
		require.ErrorContains(t, err, want)
	}
}

// Whoever makes a pass is told what is wrong with it before anybody has it.
func TestNewFleetPass_Refusals(t *testing.T) {
	r := fleettest.NewRing(t, 3)
	missing := addressed(r)
	delete(missing, "reserve-1")
	_, err := NewFleetPass(r.Raw, r.Operator.Public(), fleettest.OperatorKeyID, missing)
	require.ErrorContains(t, err, `the address of reserve-1, "", is not a host and a port`)
	_, err = NewFleetPass(r.Raw, r.Operator.Public(), "somebody", addressed(r))
	require.ErrorContains(t, err, "is signed by")

	// A stop is signed in the console, under the operator's key.
	key, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	signed, err := failover.Sign(r.Policy, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	_, err = NewFleetPass(raw, key.Public(), fleettest.OperatorKeyID, addressed(r))
	require.ErrorContains(t, err, "signs with Ed25519")

	alone := r.Policy
	alone.Schema, alone.Fleet, alone.Custody = "", nil, nil
	alone.SentinelPublicKey = r.Policy.Fleet.Servers[0].Sentinel.PublicKey
	alone.Standby = failover.Standby{Kind: "simulated", Endpoint: "https://standby.example:8443", Measurements: r.Policy.Fleet.Servers[0].Measurements}
	alone, err = failover.Sign(alone, r.Operator)
	require.NoError(t, err)
	raw, err = json.Marshal(alone)
	require.NoError(t, err)
	_, err = NewFleetPass(raw, r.Operator.Public(), fleettest.OperatorKeyID, nil)
	require.ErrorContains(t, err, "names no fleet")
}
