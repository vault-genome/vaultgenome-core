// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/test/heldtest"
)

// The section has the names both daemons read in tee.peer, and those of who
// appraises the peer: a name one of them gets, and this command does not know,
// would be refused here as misspelt.
func TestPeerSection_HasTheDaemonsNames(t *testing.T) {
	for daemon, types := range map[string]map[string]any{
		"sagvd":       {"PeerTEEConfig": peerSection{}, "PeerVerifierConfig": peerVerifierSection{}},
		"acp-compute": {"PeerTEEConfig": peerSection{}, "PeerVerifierConfig": peerVerifierSection{}},
	} {
		for theirs, ours := range types {
			require.ElementsMatch(t, namesInSource(t, "../"+daemon+"/config.go", theirs), heldtest.Names(ours), "%s: %s", daemon, theirs)
		}
	}
}

// namesInSource are the names in JSON of the fields of a struct of a source
// file: a daemon is a program, and nothing imports its types.
func namesInSource(t *testing.T, file, of string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	require.NoError(t, err)
	var names []string
	ast.Inspect(parsed, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok || spec.Name.Name != of {
			return true
		}
		for _, f := range spec.Type.(*ast.StructType).Fields.List {
			tag, err := strconv.Unquote(f.Tag.Value)
			require.NoError(t, err)
			name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			for range f.Names {
				names = append(names, name)
			}
		}
		return false
	})
	require.NotEmpty(t, names, "%s has no struct %s", file, of)
	return names
}

// What tee.peer of the worker says of its authority is held by the verifier a
// person's console builds of the pass, or no pass is made: for every setting,
// and every kind a console verifies.
func TestConsolePinOf_EverySettingIsHeldOrRefused(t *testing.T) {
	heldtest.Reader{
		Section: peerSection{},
		Kinds: []tee.Provider{tee.ProviderSimulated, tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM, tee.ProviderAWSSEVSNP,
			tee.ProviderAzureSEVSNP, tee.ProviderGCPTDX},
		Apart:   []string{"verifier"}, // a peer that a Verifier outside appraises has no pass
		Without: []string{"nitro"},
		Left:    []string{"vcek_cache_dir", "pcs_cache_dir"}, // directories of the worker's: a console keeps its own
		Says:    "the pin of the authority: tee.peer.",
		Build: func(_ *testing.T, section []byte) (tee.Verifier, error) {
			var p peerSection
			if err := json.Unmarshal(section, &p); err != nil {
				return nil, err
			}
			pin, err := consolePinOf(p)
			if err != nil {
				return nil, err
			}
			_, v, err := pin.Verifier("")
			return v, err
		},
	}.Hold(t)
}

// prefetch verifies this host's evidence as the daemon would its peer's: what
// tee.peer says is held by the verifier it builds, or refused. What names the
// peer itself is left out: this host is not the peer.
func TestPrefetchSpec_EverySettingIsHeldOrRefused(t *testing.T) {
	heldtest.Reader{
		Section: peerSection{},
		Kinds:   []tee.Provider{tee.ProviderGCPSEVSNP, tee.ProviderAzureSEVSNP, tee.ProviderGCPTDX},
		Apart:   []string{"verifier"},
		Without: []string{"nitro"},
		Left:    []string{"measurement_path", "sev_snp.chip_ids", "pcr_digests"},
		Says:    "tee.peer.",
		Build: func(t *testing.T, section []byte) (tee.Verifier, error) {
			var p peerSection
			if err := json.Unmarshal(section, &p); err != nil {
				return nil, err
			}
			var cfg teeConfigFile
			cfg.TEE.Provider, cfg.TEE.Peer = p.Provider, p
			_, peer, err := prefetchFamilies(cfg)
			require.NoError(t, err)
			spec, err := prefetchSpec(cfg, peer)
			if err != nil {
				return nil, err
			}
			own, err := hex.DecodeString(strings.Repeat("0e", 32))
			require.NoError(t, err)
			spec.AzureSEVSNP.AcceptablePCRDigests = [][]byte{own} // this host's own boot, as its vTPM says it
			return tee.BuildVerifier(spec)
		},
	}.Hold(t)
}
