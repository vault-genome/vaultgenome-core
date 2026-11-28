// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The AAD a sub-share's envelope is bound under (SubShareContext.aad), for
// contexts written down: what the second reader of key shares
// (tools/keyshare/reader.py, in keyshare's differential test) computes
// again from the same fields (finding A1-9).
//
// VG_ESCROW_WRITE_VECTORS=1 writes the file again; a change in it is a
// change of the format.
const subShareAADFile = "testdata/subshare_aad.json"

type subShareAADVector struct {
	Redealing string `json:"redealing"`
	KeyID     string `json:"key_id"`
	Sharing   string `json:"sharing"`
	Dealing   string `json:"dealing"`
	Dealer    uint32 `json:"dealer"`
	Member    uint32 `json:"member"`
	AAD       string `json:"aad"`
}

func TestSubShareAAD_Vectors(t *testing.T) {
	digest := func(label string) string {
		sum := sha256.Sum256([]byte(label))
		return hex.EncodeToString(sum[:])
	}
	var made []subShareAADVector
	for _, c := range []SubShareContext{
		{Redealing: digest("re-dealing 1"), KeyID: "genome-aaaaaaaaaaaa-g7-bbbbbbbbbbbb", Sharing: digest("sharing 1"), Dealer: 2, Member: 1, Dealing: digest("dealing 1")},
		{Redealing: digest("re-dealing 1"), KeyID: "genome-aaaaaaaaaaaa-g7-bbbbbbbbbbbb", Sharing: digest("sharing 1"), Dealer: 1, Member: 2, Dealing: digest("dealing 2")},
		{Redealing: digest("re-dealing 2"), KeyID: "genome-0123456789ab-g18446744073709551615-cdef01234567", Sharing: digest("sharing 2"), Dealer: 255, Member: 255, Dealing: digest("dealing 3")},
		{Redealing: digest("re-dealing 3"), KeyID: "genome-ffffffffffff-g0-000000000000", Sharing: digest("sharing 3"), Dealer: 1, Member: 255, Dealing: digest("dealing 4")},
	} {
		require.NoError(t, c.validate(), "%+v", c)
		made = append(made, subShareAADVector{Redealing: c.Redealing, KeyID: c.KeyID, Sharing: c.Sharing, Dealing: c.Dealing,
			Dealer: c.Dealer, Member: c.Member, AAD: hex.EncodeToString(c.aad())})
	}
	want, err := json.MarshalIndent(map[string]any{"label": subShareAADLabel, "vectors": made}, "", "  ")
	require.NoError(t, err)
	want = append(want, '\n')
	if os.Getenv("VG_ESCROW_WRITE_VECTORS") == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(subShareAADFile), 0o755))
		require.NoError(t, os.WriteFile(subShareAADFile, want, 0o644))
	}
	have, err := os.ReadFile(subShareAADFile)
	require.NoError(t, err)
	require.Equal(t, string(want), string(have), "the AAD vectors file is not what this package gives from the same contexts")
}
