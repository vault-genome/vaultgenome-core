// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// fromShares is a v2 receipt: the key was assembled from the shares of
// custodians one and three.
func fromShares(m tee.Measurement) Receipt {
	r := sample(m)
	r.Schema, r.DecisionID, r.RequestID, r.TokenID = SchemaV2, "", "", ""
	r.Custody = &Custody{
		Scheme: "shamir-pedersen-p384-v1", Threshold: 2, Sharing: strings.Repeat("5a", 32),
		Releases: []Release{
			{Index: 1, Custodian: "custodian-one", DecisionID: "dec-1", RequestID: "req-1", TokenID: "tok-1"},
			{Index: 3, Custodian: "custodian-three", DecisionID: "dec-3", RequestID: "req-3", TokenID: "tok-3"},
		},
	}
	return r
}

// A restore whose key came in shares is signed for by naming every release
// that gave the key, and the destination's chip signs that list with the
// rest.
func TestCustody_SignVerifyRoundTrip(t *testing.T) {
	dest := simulated(t, 1)
	want := fromShares(dest.Measurement())
	want.Custody.Refused = []RefusedShare{{Index: 2, Custodian: "custodian-two", TokenID: "tok-2", Reason: "the share with index 2 does not check against the commitments"}}
	signed, err := Sign(want, dest)
	require.NoError(t, err)
	got, m, err := Verify(signed, tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement()))
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, dest.Measurement(), m)
	require.NotContains(t, string(signed.Receipt), `"decision_id":""`, "a v2 receipt has no one release: the fields are absent, not empty")
	require.Contains(t, string(signed.Receipt), `"custody":{"scheme":"shamir-pedersen-p384-v1","threshold":2,"sharing":"`+strings.Repeat("5a", 32)+`","releases":[{"index":1,"custodian":"custodian-one","decision_id":"dec-1","request_id":"req-1","token_id":"tok-1"},{"index":3,`)

	// A release taken out, or put in, after the chip signed is not the receipt it signed.
	edited := signed
	edited.Receipt = []byte(strings.Replace(string(signed.Receipt), `"custodian":"custodian-three"`, `"custodian":"custodian-two"`, 1))
	require.NotEqual(t, signed.Receipt, edited.Receipt)
	_, _, err = Verify(edited, tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement()))
	require.ErrorContains(t, err, "does not verify")
}

// A receipt is of one release or of the releases of a sharing, and says
// which by its schema; each form is held to what it is.
func TestCustody_RefusesWhatIsNotOneOrTheOther(t *testing.T) {
	m := simulated(t, 1).Measurement()
	_, err := fromShares(m).Marshal()
	require.NoError(t, err)

	v1 := func(f func(r *Receipt)) Receipt { r := sample(m); f(&r); return r }
	v2 := func(f func(r *Receipt)) Receipt { r := fromShares(m); f(&r); return r }
	long := strings.Repeat("x", MaxRefusedReason+1)
	refused := func(n int) []RefusedShare {
		out := make([]RefusedShare, n)
		for i := range out {
			out[i] = RefusedShare{Index: 2, Custodian: "custodian-two", TokenID: "tok", Reason: "does not check"}
		}
		return out
	}
	for name, tc := range map[string]struct {
		r    Receipt
		want string
	}{
		"v1 with a custody section":  {v1(func(r *Receipt) { r.Custody = fromShares(m).Custody }), "custody is a section of vault-genome/restore-receipt/v2"},
		"v2 without it":              {v2(func(r *Receipt) { r.Custody = nil }), "custody required"},
		"v2 with one release beside": {v2(func(r *Receipt) { r.TokenID = "tok-1" }), "names its releases under custody"},
		"v2 with a decision beside":  {v2(func(r *Receipt) { r.DecisionID = "dec-1" }), "names its releases under custody"},
		"no key id":                  {v2(func(r *Receipt) { r.KeyID = "" }), "key_id required"},
		"no scheme":                  {v2(func(r *Receipt) { r.Custody.Scheme = "" }), `custody: scheme ""`},
		"a scheme that is no name":   {v2(func(r *Receipt) { r.Custody.Scheme = "Shamir GF(256)" }), "custody: scheme"},
		"a threshold of one":         {v2(func(r *Receipt) { r.Custody.Threshold = 1; r.Custody.Releases = r.Custody.Releases[:1] }), "threshold 1"},
		"a sharing that is no name":  {v2(func(r *Receipt) { r.Custody.Sharing = "5a5a" }), "sharing must be 64 hex"},
		"one release of two":         {v2(func(r *Receipt) { r.Custody.Releases = r.Custody.Releases[:1] }), "1 releases under a threshold of 2"},
		"three releases of two": {v2(func(r *Receipt) {
			r.Custody.Releases = append(r.Custody.Releases, Release{Index: 4, Custodian: "custodian-four", DecisionID: "d", RequestID: "r", TokenID: "t"})
		}), "3 releases under a threshold of 2"},
		"an index of zero":              {v2(func(r *Receipt) { r.Custody.Releases[0].Index = 0 }), "index 0"},
		"one index twice":               {v2(func(r *Receipt) { r.Custody.Releases[1].Index = 1 }), "index 1 after 1"},
		"out of order":                  {v2(func(r *Receipt) { r.Custody.Releases[0].Index = 5 }), "index 3 after 5"},
		"one custodian twice":           {v2(func(r *Receipt) { r.Custody.Releases[1].Custodian = "custodian-one" }), `custodian "custodian-one" released a share already`},
		"one token twice":               {v2(func(r *Receipt) { r.Custody.Releases[1].TokenID = "tok-1" }), `token "tok-1" is another release's`},
		"a release without its token":   {v2(func(r *Receipt) { r.Custody.Releases[0].TokenID = "" }), "releases[0]: custodian, decision_id, request_id and token_id required"},
		"a release without a decision":  {v2(func(r *Receipt) { r.Custody.Releases[1].DecisionID = "" }), "releases[1]: custodian, decision_id, request_id and token_id required"},
		"a release without a custodian": {v2(func(r *Receipt) { r.Custody.Releases[1].Custodian = "" }), "releases[1]: custodian, decision_id, request_id and token_id required"},
		"too many refused":              {v2(func(r *Receipt) { r.Custody.Refused = refused(MaxRefused + 1) }), "9 refused shares; a receipt names at most 8"},
		"refused without a custodian":   {v2(func(r *Receipt) { r.Custody.Refused = refused(1); r.Custody.Refused[0].Custodian = "" }), "refused[0]: index, custodian and token_id required"},
		"refused without a reason":      {v2(func(r *Receipt) { r.Custody.Refused = refused(1); r.Custody.Refused[0].Reason = "" }), "refused[0]: a reason of one line"},
		"a reason too long":             {v2(func(r *Receipt) { r.Custody.Refused = refused(1); r.Custody.Refused[0].Reason = long }), "refused[0]: a reason of one line"},
		"a reason of two lines":         {v2(func(r *Receipt) { r.Custody.Refused = refused(1); r.Custody.Refused[0].Reason = "one\ntwo" }), "refused[0]: a reason of one line"},
	} {
		raw, err := json.Marshal(tc.r)
		require.NoError(t, err, name)
		_, err = Parse(raw)
		require.ErrorContains(t, err, tc.want, name)
		_, err = tc.r.Marshal()
		require.ErrorContains(t, err, tc.want, "%s: never signed", name)
	}
	_, err = v2(func(r *Receipt) { r.Custody.Refused = refused(MaxRefused) }).Marshal()
	require.NoError(t, err, "as many refused shares as a receipt may name")
}

// Every receipt a chip signed on the hardware runs kept in this
// repository is a v1 receipt, reads as one, and is written again to the
// bytes the chip signed: what one authority's release is signed for has
// not changed.
func TestV1_RecordedReceiptsReadAndWriteToTheByte(t *testing.T) {
	root := "../../../scripts/hardware-test"
	n := 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "receipt") || !strings.HasSuffix(d.Name(), ".json") {
			return err
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var s Signed
		if json.Unmarshal(raw, &s) != nil || len(s.Receipt) == 0 {
			return nil // not a signed receipt
		}
		rc, err := Parse(s.Receipt)
		require.NoError(t, err, path)
		require.Equal(t, Schema, rc.Schema, path)
		require.Nil(t, rc.Custody, path)
		again, err := rc.Marshal()
		require.NoError(t, err, path)
		require.Equal(t, string(s.Receipt), string(again), path)
		n++
		return nil
	}))
	if n == 0 {
		t.Skip("no hardware evidence present")
	}
	require.GreaterOrEqual(t, n, 38, "the receipts recorded up to 2026-11-18")
}
