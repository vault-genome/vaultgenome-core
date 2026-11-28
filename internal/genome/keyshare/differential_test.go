// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build differential

package keyshare

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The second reader (tools/keyshare/reader.py: the standard library of
// Python, its own curve, its own hash to the curve, its own field) deals
// the sharings of the vectors file again from the written-down
// coefficients, and deals them anew as the file's re-dealings do, and
// must arrive at the same second generator, the same commitments, the
// same shares, the same sub-shares and the same keys as this package —
// and at the same bytes of every share and sub-share, the same ID of every
// dealing, and the same AAD of the sub-shares' envelopes as escrow writes
// down (finding A1-9).
func TestDifferential_SecondReader(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(root, "go.mod"))
	require.NoError(t, err, "the repository root")
	reader := filepath.Join(root, "tools", "keyshare", "reader.py")
	vectors, err := filepath.Abs(vectorsFile)
	require.NoError(t, err)
	aads := filepath.Join(root, "internal", "genome", "escrow", "testdata", "subshare_aad.json")
	out, err := exec.Command(python, "-I", reader, "--vectors", vectors, "--aad-vectors", aads).CombinedOutput()
	t.Logf("second reader: %s", out)
	require.NoError(t, err, "the second reader does not agree")
	require.Contains(t, string(out), "OK: 6 cases and 6 re-dealings")
	require.Contains(t, string(out), "the bytes of every share and sub-share and the ID of every dealing")
	require.Contains(t, string(out), "4 sub-share AADs agree")

	// And it refuses each thing spoiled, saying what: it reads what it is
	// given and holds it to the form, not only to the arithmetic.
	read := func(path string) map[string]any {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		return doc
	}
	flip := func(v any) string {
		h := v.(string)
		last := "0"
		if h[len(h)-1] == '0' {
			last = "1"
		}
		return h[:len(h)-1] + last
	}
	at := func(doc map[string]any, keys ...any) map[string]any {
		var cur any = doc
		for _, k := range keys {
			switch k := k.(type) {
			case string:
				cur = cur.(map[string]any)[k]
			case int:
				cur = cur.([]any)[k]
			}
		}
		return cur.(map[string]any)
	}
	for _, spoil := range []struct {
		name, says string
		vectors    func(doc map[string]any)
		aads       func(doc map[string]any)
	}{
		{"a share's bytes", "the bytes of the share with index 1 differ", func(d map[string]any) {
			s := at(d, "cases", 0, "dealt", 0)
			s["bytes"] = flip(s["bytes"])
		}, nil},
		{"a dealing's ID", "the ID of the dealing of share 2 differs", func(d map[string]any) {
			s := at(d, "redealings", 0, "dealings", 0)
			s["id"] = flip(s["id"])
		}, nil},
		{"a sub-share's bytes", "the bytes of the sub-share of share 2 for index 1 differ", func(d map[string]any) {
			s := at(d, "redealings", 0, "dealings", 0, "dealt", 0)
			s["bytes"] = flip(s["bytes"])
		}, nil},
		{"a new share's bytes", "the bytes of the new share with index 1 differ", func(d map[string]any) {
			s := at(d, "redealings", 0, "joined", 0)
			s["bytes"] = flip(s["bytes"])
		}, nil},
		{"a threshold of one", "1 of 3: a threshold is 2 at the least", func(d map[string]any) { at(d, "cases", 0)["threshold"] = 1 }, nil},
		{"256 shares", "2 of 256: a threshold is 2 at the least, the shares no fewer and at most 255", func(d map[string]any) { at(d, "cases", 0)["shares"] = 256 }, nil},
		{"an AAD", "AAD vector 0: the AAD differs", nil, func(d map[string]any) {
			s := at(d, "vectors", 0)
			s["aad"] = flip(s["aad"])
		}},
		{"a member of index 0", "AAD vector 1: a dealer or a member outside 1 to 255", nil, func(d map[string]any) { at(d, "vectors", 1)["member"] = 0 }},
		{"the AAD's label", "the AAD vectors are under the label", nil, func(d map[string]any) { d["label"] = "vault-genome key-sub-share v2\x00" }},
	} {
		dir := t.TempDir()
		v, a := read(vectors), read(aads)
		if spoil.vectors != nil {
			spoil.vectors(v)
		}
		if spoil.aads != nil {
			spoil.aads(a)
		}
		vp, ap := filepath.Join(dir, "vectors.json"), filepath.Join(dir, "aads.json")
		for path, doc := range map[string]map[string]any{vp: v, ap: a} {
			raw, err := json.Marshal(doc)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, raw, 0o600))
		}
		out, err := exec.Command(python, "-I", reader, "--vectors", vp, "--aad-vectors", ap).CombinedOutput()
		require.Error(t, err, "%s: the second reader took it: %s", spoil.name, out)
		require.Contains(t, string(out), spoil.says, spoil.name)
	}
}
