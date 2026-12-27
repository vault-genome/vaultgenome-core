// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// ofATurn is a v3 receipt: fromShares, with its releases made in turn 2 of
// the ring of the operator's policy serial 7.
func ofATurn(m tee.Measurement) Receipt {
	r := fromShares(m)
	r.Schema = SchemaV3
	r.Custody.Ring = &Ring{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Turn: 2}
	return r
}

// A restore whose key came in shares released in a turn of a fleet's ring
// is signed for by naming that turn beside the releases (ADR 0044,
// decision 2), and the destination's chip signs the turn with the rest.
func TestRing_SignVerifyRoundTrip(t *testing.T) {
	dest := simulated(t, 1)
	verifier := tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement())
	want := ofATurn(dest.Measurement())
	signed, err := Sign(want, dest)
	require.NoError(t, err)
	got, m, err := Verify(signed, verifier)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, dest.Measurement(), m)
	require.Contains(t, string(signed.Receipt), `"sharing":"`+strings.Repeat("5a", 32)+`","ring":{"policy_serial":7,"policy_sha256":"`+strings.Repeat("ab", 32)+`","turn":2},"releases":[`)

	// The turn changed after the chip signed is not the receipt it signed.
	edited := signed
	edited.Receipt = []byte(strings.Replace(string(signed.Receipt), `"turn":2`, `"turn":3`, 1))
	require.NotEqual(t, signed.Receipt, edited.Receipt)
	_, _, err = Verify(edited, verifier)
	require.ErrorContains(t, err, "does not verify")

	// Turn 0 is a turn: it is named, not left out.
	first := ofATurn(dest.Measurement())
	first.Custody.Ring.Turn = 0
	signed, err = Sign(first, dest)
	require.NoError(t, err)
	require.Contains(t, string(signed.Receipt), `"turn":0}`)
	got, _, err = Verify(signed, verifier)
	require.NoError(t, err)
	require.Equal(t, first, got)

	// A receipt of shares that names no turn is the v2 it was.
	plain, err := fromShares(dest.Measurement()).Marshal()
	require.NoError(t, err)
	require.NotContains(t, string(plain), `"ring"`)
}

// The schema a receipt has follows from how its key came.
func TestRing_SchemaOf(t *testing.T) {
	m := simulated(t, 1).Measurement()
	require.Equal(t, Schema, SchemaOf(nil))
	require.Equal(t, SchemaV2, SchemaOf(fromShares(m).Custody))
	require.Equal(t, SchemaV3, SchemaOf(ofATurn(m).Custody))
}

// A receipt names a turn exactly when its schema says so, and names it in
// full; a v3 receipt is a receipt of shares in everything else.
func TestRing_RefusesWhatIsNotOneOrTheOther(t *testing.T) {
	m := simulated(t, 1).Measurement()
	_, err := ofATurn(m).Marshal()
	require.NoError(t, err)
	v3 := func(f func(r *Receipt)) Receipt { r := ofATurn(m); f(&r); return r }
	for name, tc := range map[string]struct {
		r    Receipt
		want string
	}{
		"v3 without the turn":         {v3(func(r *Receipt) { r.Custody.Ring = nil }), "custody: ring required: a vault-genome/restore-receipt/v3 receipt names the turn its releases were made in"},
		"v2 with a turn":              {v3(func(r *Receipt) { r.Schema = SchemaV2 }), "custody: ring is a section of vault-genome/restore-receipt/v3; a vault-genome/restore-receipt/v2 receipt names no turn"},
		"v1 with the custody of one":  {v3(func(r *Receipt) { r.Schema, r.DecisionID, r.RequestID, r.TokenID = Schema, "dec-1", "req-1", "tok-1" }), "custody is a section of vault-genome/restore-receipt/v2"},
		"a policy of no serial":       {v3(func(r *Receipt) { r.Custody.Ring.PolicySerial = 0 }), "custody: ring: the policy the turn is under is named by a serial from 1 and the 64 hex of its digest"},
		"a policy of no digest":       {v3(func(r *Receipt) { r.Custody.Ring.PolicySHA256 = "" }), "custody: ring: the policy the turn is under is named by a serial from 1 and the 64 hex of its digest"},
		"a policy by what is no hex":  {v3(func(r *Receipt) { r.Custody.Ring.PolicySHA256 = strings.Repeat("ab", 31) + "zz" }), "custody: ring: the policy the turn is under is named by a serial from 1 and the 64 hex of its digest"},
		"v3 without custody":          {v3(func(r *Receipt) { r.Custody = nil }), "custody required"},
		"v3 with one release beside":  {v3(func(r *Receipt) { r.TokenID = "tok-1" }), "a vault-genome/restore-receipt/v3 receipt names its releases under custody"},
		"v3 with one release of two":  {v3(func(r *Receipt) { r.Custody.Releases = r.Custody.Releases[:1] }), "1 releases under a threshold of 2"},
		"a schema this build has not": {v3(func(r *Receipt) { r.Schema = "vault-genome/restore-receipt/v4" }), `schema "vault-genome/restore-receipt/v4", want`},
	} {
		raw, err := json.Marshal(tc.r)
		require.NoError(t, err, name)
		_, err = Parse(raw)
		require.ErrorContains(t, err, tc.want, name)
		_, err = tc.r.Marshal()
		require.ErrorContains(t, err, tc.want, "%s: never signed", name)
	}
	// A field of the turn this build does not know.
	raw, err := ofATurn(m).Marshal()
	require.NoError(t, err)
	_, err = Parse([]byte(strings.Replace(string(raw), `"turn":2`, `"turn":2,"of":3`, 1)))
	require.Error(t, err)
}
