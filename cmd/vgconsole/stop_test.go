// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The list that follows the one in force sets or lifts the stop, and
// carries what the list in force revokes and removes as it is: a removal
// it left out would be withdrawn. What is carried is what this person
// signed; a server that does not give the list in force, or gives another
// one, gets nothing signed.
func TestNextStop_CarriesWhatTheListInForceRevokesAndRemoves(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	now := time.Date(2026, 11, 22, 17, 0, 0, 0, time.UTC)
	revoked := map[string][]string{"gcp-sev-snp": {strings.Repeat("ab", 48)}}
	removed := []revocation.Removal{{PolicySerial: 7, PolicySHA256: strings.Repeat("cd", 32), Place: 3, SigningKeyID: "custodian-3"}}
	inForce := func(signer *crypto.SigningKey, serial uint64) []byte {
		t.Helper()
		l, err := revocation.Sign(revocation.List{Serial: serial, IssuedAt: now.Add(-time.Hour), RevokedMeasurements: revoked, RemovedCustodians: removed,
			Reason: "before", SigningKeyID: console.StopKeyID}, signer)
		require.NoError(t, err)
		raw, err := json.Marshal(l)
		require.NoError(t, err)
		return raw
	}

	first, err := nextStop(console.StopState{KeyID: console.StopKeyID}, key.Public(), false, "", now)
	require.NoError(t, err)
	require.Equal(t, revocation.List{Serial: 1, IssuedAt: now, SigningKeyID: console.StopKeyID}, first, "before the first list there is nothing to carry")

	next, err := nextStop(console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(key, 4)}, key.Public(), true, "drill", now)
	require.NoError(t, err)
	require.Equal(t, revocation.List{Serial: 5, IssuedAt: now, StopAll: true, Reason: "drill", SigningKeyID: console.StopKeyID,
		RevokedMeasurements: revoked, RemovedCustodians: removed}, next)
	signed, err := revocation.Sign(next, key)
	require.NoError(t, err)
	require.Equal(t, revocation.SchemaRemovals, signed.Schema)

	for name, tc := range map[string]struct {
		cur  console.StopState
		says string
	}{
		"no list given":          {console.StopState{KeyID: console.StopKeyID, Serial: 4}, "does not give the stop list in force"},
		"a list it cannot read":  {console.StopState{KeyID: console.StopKeyID, Serial: 4, Error: "list_path: no such file"}, "the stop list in force cannot be read (list_path: no such file)"},
		"a list of another key":  {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(other, 4)}, "not one this person signed"},
		"a list of another kid":  {console.StopState{KeyID: "operator-2", Serial: 4, List: inForce(key, 4)}, "not one this person signed"},
		"a list of other serial": {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(key, 3)}, "is of serial 3, and the server says 4"},
		"not a list":             {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: []byte("stop")}, "not one this person signed"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := nextStop(tc.cur, key.Public(), true, "drill", now)
			require.ErrorContains(t, err, tc.says)
		})
	}
}
