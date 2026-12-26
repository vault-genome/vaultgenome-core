// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package heldtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// registry reads the section as an entry of the verifier registry, after change
// has been at it, and has the verifier keep the section beside it as it was
// written.
func registry(change func(section map[string]any)) Reader {
	type kept struct {
		tee.Verifier
		section map[string]any
	}
	return Reader{
		Section: tee.RegistryEntry{},
		Kinds:   []tee.Provider{tee.ProviderGCPTDX},
		Names:   map[string]string{"measurement_path": "expected_measurement_hex", "public_key_path": "attestor_pubkey_path"},
		Says:    "verifier_registry[0].",
		Build: func(t *testing.T, entry []byte) (tee.Verifier, error) {
			var written, read map[string]any
			for _, section := range []*map[string]any{&written, &read} {
				if err := json.Unmarshal(entry, section); err != nil {
					return nil, err
				}
			}
			change(read)
			raw, err := json.Marshal(map[string]any{"verifiers": []any{read}})
			if err != nil {
				return nil, err
			}
			path := filepath.Join(t.TempDir(), "registry.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				return nil, err
			}
			specs, err := tee.LoadRegistrySpecs(path, true)
			if err != nil {
				return nil, err
			}
			v, err := tee.BuildVerifier(specs[0].Spec)
			return kept{v, written}, err
		},
	}
}

// A reader that drops a setting, that takes one its kind does not read, or
// whose section has a name the table does not know, is found out, and nothing is
// said of one that does as it should.
func TestReader_IsFoundOut(t *testing.T) {
	m := newMaterial(t)
	faults := func(r Reader) string { return strings.Join(append(r.names(), r.faults(t, m, r.Kinds[0])...), "; ") }
	if f := faults(registry(func(map[string]any) {})); f != "" {
		t.Errorf("of the registry as it is: %s", f)
	}
	for name, tc := range map[string]struct {
		reader Reader
		want   string
	}{
		"a setting dropped, and kept in a copy of the file": {registry(func(s map[string]any) { delete(s, "pcs_url") }), "pcs_url: a "},
		"another's setting dropped without a word":          {registry(func(s map[string]any) { delete(s, "csp_ids") }), "csp_ids was taken for a peer of gcp-tdx"},
		"a setting refused by another's name": {registry(func(s map[string]any) {
			if s["csp_ids"] != nil {
				delete(s, "csp_ids")
				s["nras_jwks_url"] = "https://nras.example"
			}
		}), `csp_ids was refused for a peer of gcp-tdx, and not by "verifier_registry[0].csp_ids applies to "`},
	} {
		if f := faults(tc.reader); !strings.HasPrefix(f, tc.want) || strings.Contains(f, "; ") {
			t.Errorf("%s: %q, want one fault: %q", name, f, tc.want)
		}
	}
	short := registry(func(map[string]any) {})
	short.Section = struct {
		Provider string `json:"provider"`
		New      string `json:"new"`
	}{}
	short.Without = []string{"pcs_url"}
	for _, want := range []string{"has pcs_cache_dir: false", "has settings the table does not: new"} {
		if f := strings.Join(short.names(), "; "); !strings.Contains(f, want) || strings.Contains(f, "pcs_url") {
			t.Errorf("of a section without its settings: %q, want %q", f, want)
		}
	}
}

// The table rests on Places: it has to find a value where it stands, under a
// field nobody exports and through whatever leads to it, and nowhere else.
func TestPlaces(t *testing.T) {
	type name string
	type inner struct {
		dir  name
		seen map[name][]byte
	}
	type outer struct {
		dir   string
		in    *inner
		by    any
		list  []inner
		none  *inner
		again *outer
	}
	v := &outer{dir: "/a", in: &inner{dir: "/b", seen: map[name][]byte{"/c": {1, 2}}}, by: inner{dir: "/d"}, list: []inner{{}, {dir: "/a"}}, none: nil}
	v.again = v // a value that leads back to itself ends
	for _, tc := range []struct {
		want any
		at   []string
	}{
		{"/a", []string{".dir", ".list[].dir"}},
		{"/b", []string{".in.dir"}},
		{"/c", []string{".in.seen{}"}},
		{[]byte{1, 2}, []string{".in.seen{}"}},
		{map[string][]byte{"/c": {1, 2}}, []string{".in.seen"}},
		{"/d", []string{".by.dir"}},
		{inner{dir: "/d"}, []string{".by"}},
		{uint8(2), []string{".in.seen{}[]"}},
		{"/e", nil},
		{[]byte{2, 1}, nil},
		{[]byte{1}, nil},
		{map[string][]byte{"/c": {1}}, nil},
		{struct { // of another type
			dir  name
			seen map[name][]byte
		}{dir: "/d"}, nil},
		{2, nil}, // no byte is an int
		{true, nil},
	} {
		if at := Places(v, tc.want); !slices.Equal(at, tc.at) {
			t.Errorf("%#v stands at %q, want %q", tc.want, at, tc.at)
		}
	}
}
