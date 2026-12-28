// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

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
			out[i] = RefusedShare{Index: uint32(i + 1), Custodian: fmt.Sprintf("custodian-%d", i+1), TokenID: fmt.Sprintf("tok-%d", i+1), Reason: "does not check"}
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
		"too many refused":              {v2(func(r *Receipt) { r.Custody.Refused = refused(MaxRefused + 1) }), "256 refused shares; a receipt names at most 255"},
		"a custodian refused twice":     {v2(func(r *Receipt) { r.Custody.Refused = refused(2); r.Custody.Refused[1].Index = 1 }), "refused[1]: the refused shares name each custodian once, in the order of their indices"},
		"refused out of order":          {v2(func(r *Receipt) { r.Custody.Refused = refused(2); r.Custody.Refused[0].Index = 3 }), "refused[1]: the refused shares name each custodian once, in the order of their indices"},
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

// back is what a destination that stepped back from the generation
// numbered n says of it: custodians two and three refused it.
func back(n uint64) SteppedBack {
	return SteppedBack{KeyID: "genome-s0123456789abcdef-g" + string(rune('0'+n)) + "-0123456789ab", Generation: n, Refusals: []Refusal{
		{Index: 2, Custodian: "custodian-two", DecisionID: "dec-2", RequestID: "req-2a", RefusalID: "ref-2", Reason: "generation was sealed after the cutoff"},
		{Index: 3, Custodian: "custodian-three", DecisionID: "dec-3", RequestID: "req-3a", RefusalID: "ref-3", Reason: "generation was sealed after the cutoff"},
	}}
}

// A destination that stepped back says so in its receipt (ADR 0042,
// decision 6): every generation it stepped back from, the newest first,
// each newer than the one it restored, with the custodians' refusals it
// counted. The chip signs that with the rest; a receipt of a destination
// that stepped back from nothing is to the byte what it was.
func TestCustody_SteppedBack(t *testing.T) {
	dest := simulated(t, 1)
	m := dest.Measurement()
	plain, err := fromShares(m).Marshal()
	require.NoError(t, err)
	require.NotContains(t, string(plain), "stepped_back")

	want := fromShares(m)
	want.Custody.SteppedBack = []SteppedBack{back(want.Generation + 2), back(want.Generation + 1)}
	want.Custody.SteppedBack[1].Refusals[0].RefusalID, want.Custody.SteppedBack[1].Refusals[1].RefusalID = "ref-2b", "ref-3b"
	signed, err := Sign(want, dest)
	require.NoError(t, err)
	got, _, err := Verify(signed, tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement()))
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Contains(t, string(signed.Receipt), `"stepped_back":[{"key_id":"`+want.Custody.SteppedBack[0].KeyID+`","generation":`)
	require.Contains(t, string(signed.Receipt), `"refusals":[{"index":2,"custodian":"custodian-two","decision_id":"dec-2","request_id":"req-2a","refusal_id":"ref-2","reason":"generation was sealed after the cutoff"},{"index":3,`)

	// A refusal taken out after the chip signed is not the receipt it signed.
	edited := signed
	edited.Receipt = []byte(strings.Replace(string(signed.Receipt), `"refusal_id":"ref-2"`, `"refusal_id":"ref-9"`, 1))
	require.NotEqual(t, signed.Receipt, edited.Receipt)
	_, _, err = Verify(edited, tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement()))
	require.ErrorContains(t, err, "does not verify")

	with := func(f func(r *Receipt)) Receipt {
		r := fromShares(m)
		r.Custody.SteppedBack = []SteppedBack{back(r.Generation + 2), back(r.Generation + 1)}
		r.Custody.SteppedBack[1].Refusals[0].RefusalID, r.Custody.SteppedBack[1].Refusals[1].RefusalID = "ref-2b", "ref-3b"
		f(&r)
		return r
	}
	many := func(r *Receipt) {
		r.Custody.SteppedBack = nil
		for i := MaxSteppedBack + 1; i >= 1; i-- {
			sb := back(r.Generation + uint64(i))
			sb.KeyID = sb.KeyID + "-" + string(rune('a'+i))
			r.Custody.SteppedBack = append(r.Custody.SteppedBack, sb)
		}
	}
	for name, tc := range map[string]struct {
		r    Receipt
		want string
	}{
		"in a v1 receipt":                  {func() Receipt { r := sample(m); r.Custody = with(func(*Receipt) {}).Custody; return r }(), "custody is a section of vault-genome/restore-receipt/v2"},
		"the generation that was restored": {with(func(r *Receipt) { r.Custody.SteppedBack[1].Generation = r.Generation }), "is not newer than generation"},
		"an older generation": {with(func(r *Receipt) {
			r.Custody.SteppedBack = r.Custody.SteppedBack[:1]
			r.Generation = r.Custody.SteppedBack[0].Generation + 1
		}), "is not newer than generation"},
		"the key that was restored":      {with(func(r *Receipt) { r.Custody.SteppedBack[0].KeyID = r.KeyID }), "is not newer than generation"},
		"the older first":                {with(func(r *Receipt) { b := r.Custody.SteppedBack; b[0], b[1] = b[1], b[0] }), "the generations stepped back from stand the newest first"},
		"one generation twice":           {with(func(r *Receipt) { r.Custody.SteppedBack[1].Generation = r.Custody.SteppedBack[0].Generation }), "the generations stepped back from stand the newest first"},
		"one key twice":                  {with(func(r *Receipt) { r.Custody.SteppedBack[1].KeyID = r.Custody.SteppedBack[0].KeyID }), "is named already"},
		"no key":                         {with(func(r *Receipt) { r.Custody.SteppedBack[0].KeyID = "" }), "stepped_back[0]: key_id required"},
		"more than a receipt names":      {with(many), "stepped back from 9 generations; a receipt names at most 8"},
		"no refusals":                    {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals = nil }), "stepped_back[0]: 0 refusals"},
		"an index of zero":               {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].Index = 0 }), "stepped_back[0].refusals[0]: index 0"},
		"an index above 255":             {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[1].Index = 256 }), "stepped_back[0].refusals[1]: index 256"},
		"one index twice":                {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[1].Index = 2 }), "index 2 after 2"},
		"indices out of order":           {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].Index = 7 }), "index 3 after 7"},
		"one custodian twice":            {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[1].Custodian = "custodian-two" }), `custodian "custodian-two" is counted already`},
		"one refusal twice":              {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[1].RefusalID = "ref-2" }), `refusal "ref-2" is another custodian's`},
		"a refusal without its id":       {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].RefusalID = "" }), "refusals[0]: custodian, decision_id, request_id and refusal_id required"},
		"a refusal without its request":  {with(func(r *Receipt) { r.Custody.SteppedBack[1].Refusals[1].RequestID = "" }), "stepped_back[1].refusals[1]: custodian, decision_id, request_id and refusal_id required"},
		"a refusal without its decision": {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].DecisionID = "" }), "refusals[0]: custodian, decision_id, request_id and refusal_id required"},
		"a refusal without a custodian":  {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].Custodian = "" }), "refusals[0]: custodian, decision_id, request_id and refusal_id required"},
		"a refusal without a reason":     {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].Reason = "" }), "refusals[0]: a reason of one line"},
		"a reason too long": {with(func(r *Receipt) {
			r.Custody.SteppedBack[0].Refusals[0].Reason = strings.Repeat("x", MaxRefusedReason+1)
		}), "refusals[0]: a reason of one line"},
		"a reason of two lines": {with(func(r *Receipt) { r.Custody.SteppedBack[0].Refusals[0].Reason = "one\ntwo" }), "refusals[0]: a reason of one line"},
	} {
		raw, err := json.Marshal(tc.r)
		require.NoError(t, err, name)
		_, err = Parse(raw)
		require.ErrorContains(t, err, tc.want, name)
		_, err = tc.r.Marshal()
		require.ErrorContains(t, err, tc.want, "%s: never signed", name)
	}

	// As many as a receipt may name.
	full := with(func(r *Receipt) {
		many(r)
		r.Custody.SteppedBack = r.Custody.SteppedBack[1:]
	})
	_, err = full.Marshal()
	require.NoError(t, err)
}

// A reason is fitted to a receipt before it goes into one: one line, no
// longer than a receipt carries, with how it begins and how it ends, and made
// of characters alone. One that is cut in two, or that another program wrote
// wrong, is written out with another in its place, three bytes long: the
// receipt that is read back is then longer than the one that was signed for,
// and is refused.
func TestReason(t *testing.T) {
	require.Equal(t, "one two three", Reason("  one\n two\r\n\tthree "))
	require.Equal(t, strings.Repeat("r", 256), Reason(strings.Repeat("r", 256)))
	require.Equal(t, strings.Repeat("r", 166)+" … "+strings.Repeat("s", 85), Reason(strings.Repeat("r", 200)+strings.Repeat("s", 200)))
	require.Equal(t, "caf\uFFFD is closed", Reason("caf\xe9 is\nclosed"))
	for lead := range 4 {
		for _, sign := range []string{"—", "\xff\xfe r"} {
			got := Reason(strings.Repeat("r", lead) + strings.Repeat(sign, 200))
			require.LessOrEqual(t, len(got), MaxRefusedReason, "%d bytes before %q", lead, sign)
			require.True(t, utf8.ValidString(got), "%d bytes before: %q", lead, got)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			var back string
			require.NoError(t, json.Unmarshal(raw, &back))
			require.Equal(t, got, back, "what is read back is what was written")
		}
	}
	// In a receipt: a refused share whose reason was fitted is signed for
	// and read back.
	m := simulated(t, 1).Measurement()
	r := fromShares(m)
	r.Custody.Refused = []RefusedShare{{Index: 2, Custodian: "custodian-two", TokenID: "tok-2", Reason: Reason(strings.Repeat("r", MaxRefusedReason-1) + "— and more")}}
	raw, err := r.Marshal()
	require.NoError(t, err)
	_, err = Parse(raw)
	require.NoError(t, err)
}

// Every receipt a chip signed on the hardware runs kept in this
// repository reads as the schema it names, and is written again to the
// bytes the chip signed: what it is signed for has not changed. One
// authority's release is a v1 receipt, with no custody; a key assembled
// from shares a v2 one, with its custody — the receipts of the
// authority-quorum kit's runs, which come into the tree with step 14 of
// ADR 0042, and which a workstation holds there before they are
// committed. As first written every receipt had to be a v1 one, and the
// first record of part two on servers, in the tree uncommitted, failed
// the test.
func TestRecorded_ReceiptsReadAndWriteToTheByte(t *testing.T) {
	root := "../../../scripts/hardware-test"
	v1, v2 := 0, 0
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
		switch rc.Schema {
		case Schema:
			require.Nil(t, rc.Custody, path)
			v1++
		case SchemaV2:
			require.NotNil(t, rc.Custody, path)
			v2++
		default:
			t.Fatalf("%s: a receipt of schema %q", path, rc.Schema)
		}
		again, err := rc.Marshal()
		require.NoError(t, err, path)
		require.Equal(t, string(s.Receipt), string(again), path)
		return nil
	}))
	require.GreaterOrEqual(t, v1, 38, "the v1 receipts recorded up to 2026-11-18")
	t.Logf("%d v1 receipts and %d v2 receipts read and written to the byte", v1, v2)
}

// A receipt names the releases that came late, under the destination's
// signature with the rest (finding A6-9): each of a custodian whose share
// did not give the key, under a token of its own, in the order of their
// indices. One of a custodian whose share gave the key is not late; nor
// one under another release's token; nor one out of order, or with a part
// of its name missing.
func TestCustody_TheReleasesThatCameLate(t *testing.T) {
	dest := simulated(t, 1)
	want := fromShares(dest.Measurement())
	want.Custody.Late = []Release{{Index: 2, Custodian: "custodian-two", DecisionID: "dec-2", RequestID: "req-2", TokenID: "tok-2"},
		{Index: 4, Custodian: "custodian-four", DecisionID: "dec-4", RequestID: "req-4", TokenID: "tok-4"}}
	signed, err := Sign(want, dest)
	require.NoError(t, err)
	got, _, err := Verify(signed, tee.NewSimulatedVerifier(dest.PublicKey(), dest.Measurement()))
	require.NoError(t, err)
	require.Equal(t, want, got)

	for name, c := range map[string]struct {
		edit func(c *Custody)
		says string
	}{
		"of a custodian whose share gave the key": {func(c *Custody) {
			c.Late[0] = Release{Index: 3, Custodian: "custodian-three", DecisionID: "dec-3b", RequestID: "req-3b", TokenID: "tok-3b"}
		}, "late[0]: custodian 3's share gave the key"},
		"under the token of a release that gave the key": {func(c *Custody) { c.Late[0].TokenID = "tok-1" }, `late[0]: token "tok-1" is another release's`},
		"two under one token":                            {func(c *Custody) { c.Late[1].TokenID = "tok-2" }, `late[1]: token "tok-2" is another release's`},
		"out of the order of their indices":              {func(c *Custody) { c.Late[0], c.Late[1] = c.Late[1], c.Late[0] }, "late[1]: index 2 after 4"},
		"with no decision":                               {func(c *Custody) { c.Late[1].DecisionID = "" }, "late[1]: custodian, decision_id, request_id and token_id required"},
		"of no index":                                    {func(c *Custody) { c.Late[0].Index = 0 }, "late[0]: index 0"},
	} {
		r := fromShares(dest.Measurement())
		r.Custody.Late = append([]Release(nil), want.Custody.Late...)
		c.edit(r.Custody)
		err := r.Validate()
		require.ErrorContains(t, err, c.says, name)
	}
}
