// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// recordedV1 is a list that removes no custodian, as the code before
// removals signed it: the operator's key from the seed 1, 2, ... 32.
const recordedV1 = `{"schema":"vault-genome/revocation/v1","serial":7,"issued_at":"2026-11-22T16:00:00Z","stop_all":false,"revoked_measurements":{"gcp-sev-snp":["000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"]},"reason":"a host of the custodians","signing_key_id":"operator-1","signature":"vSZgouVRSZYi4bajm8GKxkgINA2QbXsewxYV93LD/sLLTppbdWV9Vhylczkh5wnfChXo4Qw3UQhgFNdVgxRjAg=="}`

// A list that removes no custodian is of version 1, byte for byte as it
// was before removals were: every reader of version 1 reads it.
func TestSign_AListThatRemovesNoCustodianIsAsItWas(t *testing.T) {
	t.Parallel()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	key, err := crypto.SigningKeyFromSeed(crypto.SuiteEd25519, seed)
	require.NoError(t, err)
	for name, removals := range map[string][]Removal{"none": nil, "an empty list of them": {}} {
		t.Run(name, func(t *testing.T) {
			l, err := Sign(List{Serial: 7, IssuedAt: time.Date(2026, 11, 22, 16, 0, 0, 0, time.UTC),
				RevokedMeasurements: map[string][]string{"gcp-sev-snp": {hex.EncodeToString(make([]byte, 48))}},
				RemovedCustodians:   removals,
				Reason:              "a host of the custodians", SigningKeyID: "operator-1"}, key)
			require.NoError(t, err)
			raw, err := json.Marshal(l)
			require.NoError(t, err)
			require.Equal(t, recordedV1, string(raw))
			got, err := Parse(raw, key.Public(), "operator-1")
			require.NoError(t, err)
			require.Equal(t, Schema, got.Schema)
			require.Empty(t, got.RemovedCustodians)
		})
	}
}

// The lists on record were signed before removals were. Read by this
// build, each is of version 1 and writes back to the very bytes the kit
// wrote, so that the operator's signature over it verifies as it did.
func TestRecordedListsAreReadAsTheyWere(t *testing.T) {
	t.Parallel()
	lists, err := filepath.Glob(filepath.Join("..", "..", "..", "scripts", "hardware-test", "*", "evidence", "*", "*", "stop-*.json"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(lists), 15, "the stop lists the kits recorded")
	for _, path := range lists {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		l, err := decode(raw)
		require.NoError(t, err, path)
		require.Equal(t, Schema, l.Schema, path)
		again, err := json.MarshalIndent(l, "", "  ")
		require.NoError(t, err)
		require.Equal(t, string(raw), string(again)+"\n", path)
	}
}

var (
	digestA = strings.Repeat("a", 64)
	digestB = strings.Repeat("b", 64)
)

// A list that removes custodians is of version 2, its removals in their
// one order; a policy is named by its serial and its digest both.
func TestSign_RemovalsMakeAListOfVersionTwo(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	in := []Removal{
		{PolicySerial: 4, PolicySHA256: digestB, Place: 1, SigningKeyID: "custodian-1"},
		{PolicySerial: 3, PolicySHA256: digestA, Place: 2, SigningKeyID: "custodian-2"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 3, SigningKeyID: "custodian-3"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "reserve-1"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"},
	}
	given := slices.Clone(in)
	raw := signed(t, priv, List{Serial: 5, RemovedCustodians: in})
	require.Equal(t, given, in, "Sign orders a copy, and leaves the caller's removals as they were")
	l, err := Parse(raw, pub, "operator-1")
	require.NoError(t, err)
	require.Equal(t, SchemaRemovals, l.Schema)
	require.Equal(t, []Removal{
		{PolicySerial: 3, PolicySHA256: digestA, Place: 2, SigningKeyID: "custodian-2"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "reserve-1"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 3, SigningKeyID: "custodian-3"},
		{PolicySerial: 4, PolicySHA256: digestB, Place: 1, SigningKeyID: "custodian-1"},
	}, l.RemovedCustodians)
	require.Equal(t, []Removal{
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "reserve-1"},
		{PolicySerial: 4, PolicySHA256: digestA, Place: 3, SigningKeyID: "custodian-3"},
	}, l.Removes(4, digestA))
	require.Equal(t, []Removal{{PolicySerial: 4, PolicySHA256: digestB, Place: 1, SigningKeyID: "custodian-1"}}, l.Removes(4, digestB))
	require.Empty(t, l.Removes(3, digestB), "a policy of that serial and another digest")
	require.Empty(t, l.Removes(5, digestA), "a policy of that digest and another serial")
	denied, _ := l.Denies(tee.ProviderGCPSEVSNP, measured)
	require.False(t, denied, "a removal stops no release")
}

// Each removal says one thing, and says it once.
func TestSign_RefusesMalformedRemovals(t *testing.T) {
	t.Parallel()
	_, priv := operatorKey(t)
	ok := Removal{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"}
	with := func(f func(*Removal)) []Removal {
		r := ok
		f(&r)
		return []Removal{r}
	}
	many := make([]Removal, MaxRemovals+1)
	for i := range many {
		many[i] = Removal{PolicySerial: uint64(i + 1), PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"}
	}
	for name, tc := range map[string]struct {
		l    List
		says string
	}{
		"removals in a list of version 1": {List{Schema: Schema, RemovedCustodians: []Removal{ok}}, "a list that removes custodians is of schema"},
		"version 2 with no removal":       {List{Schema: SchemaRemovals}, "removes a custodian at least"},
		"policy serial 0":                 {List{RemovedCustodians: with(func(r *Removal) { r.PolicySerial = 0 })}, "a policy's serial is at least 1"},
		"a digest too short":              {List{RemovedCustodians: with(func(r *Removal) { r.PolicySHA256 = digestA[:62] })}, "lowercase hex digits"},
		"a digest in capitals":            {List{RemovedCustodians: with(func(r *Removal) { r.PolicySHA256 = strings.ToUpper(digestA) })}, "lowercase hex digits"},
		"a digest not hex":                {List{RemovedCustodians: with(func(r *Removal) { r.PolicySHA256 = strings.Repeat("g", 64) })}, "lowercase hex digits"},
		"place 0":                         {List{RemovedCustodians: with(func(r *Removal) { r.Place = 0 })}, "a place is 1 to 255"},
		"a place past the last":           {List{RemovedCustodians: with(func(r *Removal) { r.Place = keyshare.MaxShares + 1 })}, "a place is 1 to 255"},
		"no signing key ID":               {List{RemovedCustodians: with(func(r *Removal) { r.SigningKeyID = "" })}, "a signing key ID of 0 bytes"},
		"a signing key ID too long":       {List{RemovedCustodians: with(func(r *Removal) { r.SigningKeyID = strings.Repeat("k", maxKeyID+1) })}, "a signing key ID of 129 bytes"},
		"one machine in two places": {List{RemovedCustodians: []Removal{ok, {PolicySerial: 4, PolicySHA256: digestA, Place: 2, SigningKeyID: "custodian-1"}}},
			"a second time"},
		"one removal twice":         {List{RemovedCustodians: []Removal{ok, ok}}, "is not after the removal before it"},
		"more removals than places": {List{RemovedCustodians: many}, "a list carries 255 at most"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.l.Serial, tc.l.IssuedAt, tc.l.SigningKeyID = 1, time.Now(), "k"
			_, err := Sign(tc.l, priv)
			require.ErrorContains(t, err, tc.says)
		})
	}
}

// A reader holds a list to the one order of its removals, which Sign
// gives it, to the operator's signature over them, and to the fields it
// knows.
func TestParse_RefusesRemovalsOutOfOrderAddedOrUnknown(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	one := Removal{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"}
	two := Removal{PolicySerial: 4, PolicySHA256: digestA, Place: 2, SigningKeyID: "custodian-2"}

	// Out of their order, under the operator's own signature: signed by
	// hand, as Sign does not sign it.
	l := List{Schema: SchemaRemovals, Serial: 6, IssuedAt: time.Date(2026, 11, 22, 16, 0, 0, 0, time.UTC), SigningKeyID: "operator-1",
		RemovedCustodians: []Removal{two, one}}
	msg, err := l.signedBytes()
	require.NoError(t, err)
	l.Signature, err = priv.Sign(msg)
	require.NoError(t, err)
	raw, err := json.Marshal(l)
	require.NoError(t, err)
	_, err = Parse(raw, pub, "operator-1")
	require.ErrorContains(t, err, "is not after the removal before it")

	// A removal put into a list of version 1 after it was signed.
	var edited map[string]any
	require.NoError(t, json.Unmarshal(signed(t, priv, List{Serial: 6}), &edited))
	edited["schema"] = SchemaRemovals
	edited["removed_custodians"] = []Removal{one}
	added, err := json.Marshal(edited)
	require.NoError(t, err)
	_, err = Parse(added, pub, "operator-1")
	require.ErrorContains(t, err, "signature does not verify under the operator key")

	// A removal with a field this reader does not know.
	good := string(signed(t, priv, List{Serial: 6, RemovedCustodians: []Removal{one}}))
	require.Contains(t, good, `"place":1,`)
	_, err = Parse([]byte(strings.Replace(good, `"place":1,`, `"place":1,"until":"never",`, 1)), pub, "operator-1")
	require.ErrorContains(t, err, "unknown field")
}

// The digest is of the list as the operator signed it, the signature
// with it.
func TestDigest_IsOfTheSignedList(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	l, err := Parse(signed(t, priv, List{Serial: 8, RemovedCustodians: []Removal{{PolicySerial: 4, PolicySHA256: digestA, Place: 1, SigningKeyID: "custodian-1"}}}), pub, "operator-1")
	require.NoError(t, err)
	canonical, err := crypto.CanonicalJSON(l)
	require.NoError(t, err)
	sum := sha256.Sum256(canonical)
	require.Equal(t, sum[:], l.Digest())
	later := l
	later.Serial = 9
	require.NotEqual(t, l.Digest(), later.Digest())
	unsigned := l
	unsigned.Signature = nil
	require.NotEqual(t, l.Digest(), unsigned.Digest(), "the signature is of the digest")
}

// A removal names a machine as the statements of the custodians name it.
func TestRemoval_ASigningKeyIDIsBoundAsAStatementBoundsIt(t *testing.T) {
	t.Parallel()
	require.Equal(t, statement.MaxMachineID, maxKeyID)
}
