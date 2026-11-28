// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// The operator's signed stop list is read as written, and as every reader
// reads it (finding A6-10): nothing after the document, no name given
// twice in one object — nor twice but for its case —, and no name that
// matches a field only by its letters folded.
func TestAStopListIsReadAsWrittenAndAsEveryReaderReadsIt(t *testing.T) {
	t.Parallel()
	pub, priv := operatorKey(t)
	var s List
	require.NoError(t, json.Unmarshal(signed(t, priv, List{Serial: 3, RevokedMeasurements: map[string][]string{"gcp-sev-snp": {hex.EncodeToString(measured)}}, Reason: "host compromised"}), &s))
	raw, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	_, err = Parse(raw, pub, "operator-1")
	require.NoError(t, err, "the list as acpctl writes it")
	for name, tc := range map[string]struct {
		edit func([]byte) []byte
		want string
	}{
		"a document after it": {func(r []byte) []byte { return append(r, []byte("\n{}")...) }, "trailing data"},
		"a measurement's kind given twice": {func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"gcp-sev-snp": [`), []byte(`"gcp-sev-snp": [], "gcp-sev-snp": [`), 1)
		}, `"gcp-sev-snp" is given twice`},
		"a name that matches a field only by its case": {func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"reason": `), []byte(`"Reason": `), 1)
		}, `"Reason"`},
	} {
		edited := tc.edit(raw)
		require.NotEqual(t, raw, edited, name)
		_, err := Parse(edited, pub, "operator-1")
		require.ErrorContains(t, err, tc.want, name)
	}
}
