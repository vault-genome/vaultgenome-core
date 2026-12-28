// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// Sign has the operator's key, of every suite, and says what is wrong where it
// has none or where the list names an algorithm that nobody knows.
func TestSign_UnderEverySuite(t *testing.T) {
	t.Parallel()
	list := List{Serial: 1, IssuedAt: time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC), StopAll: true, SigningKeyID: "operator-1"}
	for _, suite := range crypto.Suites() {
		if suite.Available() != nil {
			continue
		}
		key, err := crypto.GenerateSigningKey(suite, nil)
		require.NoError(t, err)
		raw := signed(t, key, list)
		read, err := Parse(raw, key.Public(), "operator-1")
		require.NoError(t, err, suite)
		require.Equal(t, crypto.RecordAlg(suite), read.Alg)

		key.Zeroize()
		_, err = Sign(list, key)
		require.ErrorContains(t, err, "empty signing key", suite)
	}
	_, err := Sign(list, nil)
	require.ErrorContains(t, err, "operator key required")

	pub, priv := operatorKey(t)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(signed(t, priv, list), &fields))
	fields["alg"] = "rsa-pss"
	raw, err := json.Marshal(fields)
	require.NoError(t, err)
	_, err = Parse(raw, pub, "operator-1")
	require.ErrorContains(t, err, "revocation: alg: ")
}

// The last place, the longest name and the most removals are within a list.
func TestSign_RemovalsAtTheirBounds(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	most := make([]Removal, MaxRemovals)
	for i := range most {
		most[i] = Removal{PolicySerial: uint64(i + 1), PolicySHA256: digestA, Place: keyshare.MaxShares, SigningKeyID: strings.Repeat("k", maxKeyID)}
	}
	read, err := Parse(signed(t, priv, List{Serial: 1, RemovedCustodians: most}), pub, "operator-1")
	require.NoError(t, err)
	require.Equal(t, most, read.RemovedCustodians)

	most[0].PolicySHA256 = digestA[1:]
	_, err = Sign(List{Serial: 1, IssuedAt: time.Now(), SigningKeyID: "operator-1", RemovedCustodians: most}, priv)
	require.ErrorContains(t, err, "is not 64 lowercase hex digits")
}

// A list is known again in whatever form its JSON is written, and no other is
// taken for it.
func TestList_Is(t *testing.T) {
	t.Parallel()
	_, priv := operatorKey(t)
	raw, other := signed(t, priv, List{Serial: 1, StopAll: true}), signed(t, priv, List{Serial: 1})
	var list List
	require.NoError(t, json.Unmarshal(raw, &list))
	var spread bytes.Buffer
	require.NoError(t, json.Indent(&spread, raw, "", "  "))
	require.NotEqual(t, raw, spread.Bytes())
	for form, is := range map[string]bool{string(raw): true, spread.String(): true, string(other): false, "{": false, "": false} {
		require.Equal(t, is, list.Is([]byte(form)), form)
	}
}

// A host with no name that others share knows its own alone, whatever stands
// before the mark that sets a host's name apart.
func TestSigner_GoesBy(t *testing.T) {
	t.Parallel()
	alone, one := Signer{KeyID: "stop"}, Signer{KeyID: "stop@aa", Shared: "stop"}
	for name, goes := range map[string][2]bool{
		"stop": {true, true}, "stop@aa": {false, true}, "stop@bb": {false, true}, "stopped": {false, false}, "@aa": {false, false}, "": {false, false},
	} {
		require.Equal(t, goes, [2]bool{alone.GoesBy(name), one.GoesBy(name)}, name)
	}
}
