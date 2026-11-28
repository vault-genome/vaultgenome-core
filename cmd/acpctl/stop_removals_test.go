// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// policyWithReserve is the policy of three custodians that custodyPolicy
// signs, with one machine of the reserve, reserve-1.
func policyWithReserve(t *testing.T, dir string) (policyPath, operatorPub string, pol failover.Policy) {
	t.Helper()
	_, sentinelPub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, _, pol = custodyPolicy(t, dir, sentinelPub, func(p *failover.Policy) {
		signing, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		require.NoError(t, err)
		chip, err := tee.NewSimulated([]byte("custodian-image"), bytes.Repeat([]byte{0x60}, 32))
		require.NoError(t, err)
		key, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		require.NoError(t, err)
		pemBytes, err := escrow.PublicPEM(key.PublicKey())
		require.NoError(t, err)
		p.Custody.Reserve = []failover.Custodian{{
			SigningKeyID: "reserve-1", SigningPublicKey: signing.Public().Bytes, EscrowPublicKeyPEM: string(pemBytes),
			Kind: "simulated", Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey(),
			Endpoint: "https://reserve-1.test", Place: "place-4",
		}}
	})
	return policyPath, operatorPub, pol
}

// The operator removes a custodian of a failover policy, and a machine of
// its reserve that a replacement brought into a place: the list names the
// policy by its serial and digest, each place and each machine's signing
// key ID, and verify shows them with the list's digest, by which a
// custodian's record names the list.
func TestStop_IssueRemovesCustodiansOfAPolicy(t *testing.T) {
	dir := t.TempDir()
	policyPath, operatorPub, pol := policyWithReserve(t, dir)
	seed, pub, list := filepath.Join(dir, "stop.seed"), filepath.Join(dir, "stop.pem"), filepath.Join(dir, "stop.json")
	code, _, stderr := runStop("keygen", "-out", seed, "-pub", pub)
	require.Equal(t, 0, code, stderr)

	code, _, stderr = runStop("issue", "-key", seed, "-kid", "operator-1", "-serial", "8", "-out", list,
		"-policy", policyPath, "-policy-pubkey", operatorPub, "-policy-kid", "operator-1",
		"-remove-custodian", "3:custodian-3", "-remove-custodian", "1:reserve-1")
	require.Equal(t, 0, code, stderr)
	raw, err := os.ReadFile(list)
	require.NoError(t, err)
	stopPub, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	l, err := revocation.Parse(raw, stopPub, "operator-1")
	require.NoError(t, err)
	digest := hex.EncodeToString(pol.Digest())
	require.Equal(t, revocation.SchemaRemovals, l.Schema)
	require.Equal(t, []revocation.Removal{
		{PolicySerial: pol.Serial, PolicySHA256: digest, Place: 1, SigningKeyID: "reserve-1"},
		{PolicySerial: pol.Serial, PolicySHA256: digest, Place: 3, SigningKeyID: "custodian-3"},
	}, l.RemovedCustodians)

	code, stdout, stderr := runStop("verify", "-in", list, "-pubkey", pub, "-kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "  digest: "+hex.EncodeToString(l.Digest())+" (a custodian's record names the list by it)\n")
	require.Contains(t, stdout, "  removed custodian custodian-3 in place 3 of policy serial 3 ("+digest[:12]+"): the custodians hold it lost, and replace it\n")
	require.Contains(t, stdout, "  removed custodian reserve-1 in place 1 of policy serial 3 ("+digest[:12]+"): the custodians hold it lost, and replace it\n")

	// A list without removals is of the first version, as before.
	code, _, stderr = runStop("issue", "-key", seed, "-kid", "operator-1", "-serial", "9", "-out", list)
	require.Equal(t, 0, code, stderr)
	raw, err = os.ReadFile(list)
	require.NoError(t, err)
	l, err = revocation.Parse(raw, stopPub, "operator-1")
	require.NoError(t, err)
	require.Equal(t, revocation.Schema, l.Schema)
	require.NotContains(t, string(raw), "removed_custodians")
}

// A removal is of a machine the policy names, in a place of its set, under
// a policy the operator signed; anything else is refused, and no list is
// written.
func TestStop_IssueRefusesARemovalThePolicyDoesNotHave(t *testing.T) {
	dir := t.TempDir()
	policyPath, operatorPub, _ := policyWithReserve(t, dir)
	seed, pub := filepath.Join(dir, "stop.seed"), filepath.Join(dir, "stop.pem")
	code, _, stderr := runStop("keygen", "-out", seed, "-pub", pub)
	require.Equal(t, 0, code, stderr)
	issue := func(list string, extra ...string) []string {
		return append([]string{"issue", "-key", seed, "-kid", "operator-1", "-serial", "8", "-out", list}, extra...)
	}
	policy := func(pub string, removals ...string) []string {
		args := []string{"-policy", policyPath, "-policy-pubkey", pub, "-policy-kid", "operator-1"}
		for _, r := range removals {
			args = append(args, "-remove-custodian", r)
		}
		return args
	}
	for name, tc := range map[string]struct {
		args []string
		code int
		says string
	}{
		"a removal without the policy":       {[]string{"-remove-custodian", "3:custodian-3"}, 2, "go together"},
		"the policy without a removal":       {policy(operatorPub), 2, "go together"},
		"the policy without its key":         {[]string{"-policy", policyPath, "-remove-custodian", "3:custodian-3"}, 2, "go together"},
		"no place":                           {policy(operatorPub, "custodian-3"), 2, "must be place:signing_key_id"},
		"a place that is no number":          {policy(operatorPub, "three:custodian-3"), 2, "must be place:signing_key_id"},
		"no signing key ID":                  {policy(operatorPub, "3:"), 2, "must be place:signing_key_id"},
		"place 0":                            {policy(operatorPub, "0:custodian-1"), 1, "has places 1 to 3"},
		"a place the set does not have":      {policy(operatorPub, "4:reserve-1"), 1, "has places 1 to 3"},
		"a custodian in another place":       {policy(operatorPub, "1:custodian-3"), 1, "names custodian-3 as the custodian in place 3"},
		"a machine the policy does not name": {policy(operatorPub, "2:custodian-9"), 1, `names no custodian and no machine of its reserve "custodian-9"`},
		"a policy under another key":         {policy(pub, "3:custodian-3"), 1, "--policy:"},
		"no policy file":                     {[]string{"-policy", filepath.Join(dir, "absent.json"), "-policy-pubkey", operatorPub, "-policy-kid", "operator-1", "-remove-custodian", "3:custodian-3"}, 1, "--policy:"},
	} {
		t.Run(name, func(t *testing.T) {
			list := filepath.Join(t.TempDir(), "stop.json")
			code, _, stderr := runStop(issue(list, tc.args...)...)
			require.Equal(t, tc.code, code, stderr)
			require.Contains(t, stderr, tc.says)
			_, err := os.Stat(list)
			require.ErrorIs(t, err, os.ErrNotExist, "no list is written")
		})
	}
}
