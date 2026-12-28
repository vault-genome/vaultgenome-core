// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func kdsChainFixture(t *testing.T, product string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "shared", "tee", "testdata", "amd", "kds-"+product+"-cert_chain.pem"))
	require.NoError(t, err)
	return b
}

func kdsTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for _, p := range []string{"Milan", "Genoa", "Turin"} {
		p := p
		mux.HandleFunc("/vcek/v1/"+p+"/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(kdsChainFixture(t, p))
		})
	}
	for _, p := range []string{"Genoa", "Turin"} {
		mux.HandleFunc("/vlek/v1/"+p+"/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(kdsChainFixture(t, "vlek-"+p))
		})
		mux.HandleFunc("/trimmed/vcek/v1/"+p+"/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.TrimSpace(kdsChainFixture(t, p)))
		})
	}
	mux.HandleFunc("/swapped/vcek/v1/Milan/cert_chain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(kdsChainFixture(t, "Genoa"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestTeeFetchAMDChain_WritesTheVerifiedChain(t *testing.T) {
	srv := kdsTestServer(t)
	out := filepath.Join(t.TempDir(), "amd-genoa-cert_chain.pem")
	var stdout, stderr bytes.Buffer
	code := teeCmd([]string{"fetch-amd-chain", "--product", "genoa", "--out", out, "--kds-url", srv.URL}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, kdsChainFixture(t, "Genoa"), got, "written byte for byte as KDS served it")
	require.Contains(t, stdout.String(), "the Genoa VCEK chain")
	require.Contains(t, stdout.String(), "CN=ARK-Genoa, sha256 4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1")

	// An existing file is kept unless --force, and so is a link that leads
	// nowhere: what it leads to may be on a disk that is not mounted yet.
	link := filepath.Join(t.TempDir(), "chain.pem")
	require.NoError(t, os.Symlink("not mounted", link))
	for _, there := range []string{out, link} {
		stderr.Reset()
		code = teeCmd([]string{"fetch-amd-chain", "--product", "milan", "--out", there, "--kds-url", srv.URL}, &stdout, &stderr)
		require.Equal(t, 2, code)
		require.Contains(t, stderr.String(), there+" exists; pass --force")
	}
	require.NoFileExists(t, filepath.Join(filepath.Dir(link), "not mounted"))
	stderr.Reset()
	code = teeCmd([]string{"fetch-amd-chain", "--product", "milan", "--out", out, "--kds-url", srv.URL, "--force"}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	got, err = os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, kdsChainFixture(t, "Milan"), got)
}

// The chains of several product lines go into one file, in the order named, each
// once, and each is said; one that cannot be had leaves nothing written.
func TestTeeFetchAMDChain_OfSeveralLines(t *testing.T) {
	srv := kdsTestServer(t)
	out := filepath.Join(t.TempDir(), "amd-cert_chain.pem")
	var stdout, stderr bytes.Buffer
	require.Equal(t, 1, teeCmd([]string{"fetch-amd-chain", "--product", "milan,rome", "--out", out, "--kds-url", srv.URL}, &stdout, &stderr))
	require.Contains(t, stderr.String(), `unknown AMD product line "rome"`)
	require.Empty(t, stdout.String())
	require.NoFileExists(t, out)

	require.Equal(t, 0, teeCmd([]string{"fetch-amd-chain", "--product", "genoa, Milan,genoa", "--out", out, "--kds-url", srv.URL}, &stdout, &stderr), stderr.String())
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, append(kdsChainFixture(t, "Genoa"), kdsChainFixture(t, "Milan")...), got)
	infos, err := tee.VerifyAMDCertChains(got)
	require.NoError(t, err)
	require.Len(t, infos, 2)
	require.Equal(t, fmt.Sprintf("wrote %s, %d bytes\n", out, len(got))+
		"the Genoa VCEK chain\n  ASK: CN=SEV-Genoa\n  ARK: CN=ARK-Genoa, sha256 "+tee.AMDRootFingerprintSHA256["Genoa"]+" — a root this build pins (ADR 0024)\n"+
		"the Milan VCEK chain\n  ASK: CN=SEV-Milan\n  ARK: CN=ARK-Milan, sha256 "+tee.AMDRootFingerprintSHA256["Milan"]+" — a root this build pins (ADR 0024)\n", stdout.String())

	// A mirror may leave out the end of a chain's last line.
	require.Equal(t, 0, teeCmd([]string{"fetch-amd-chain", "--product", "genoa,turin", "--out", out, "--force", "--kds-url", srv.URL + "/trimmed"}, &stdout, &stderr), stderr.String())
	got, err = os.ReadFile(out)
	require.NoError(t, err)
	infos, err = tee.VerifyAMDCertChains(got)
	require.NoError(t, err)
	require.Len(t, infos, 2)
}

// The chain above the key AMD issues to a cloud provider has an intermediate of
// its own, and is said by it.
func TestTeeFetchAMDChain_OfAProvidersKey(t *testing.T) {
	srv := kdsTestServer(t)
	out := filepath.Join(t.TempDir(), "amd-vlek-cert_chain.pem")
	var stdout, stderr bytes.Buffer
	require.Equal(t, 0, teeCmd([]string{"fetch-amd-chain", "--signer", "vlek", "--product", "genoa", "--out", out, "--kds-url", srv.URL}, &stdout, &stderr), stderr.String())
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, kdsChainFixture(t, "vlek-Genoa"), got)
	require.Equal(t, fmt.Sprintf("wrote %s, %d bytes\n", out, len(got))+
		"the Genoa VLEK chain\n  ASVK: CN=SEV-VLEK-Genoa\n  ARK: CN=ARK-Genoa, sha256 "+tee.AMDRootFingerprintSHA256["Genoa"]+" — a root this build pins (ADR 0024)\n", stdout.String())
}

// A deployment is made with the chains its peer's chip may need: one, or
// several in one file named after them.
func TestProvision_FetchesTheChainsNamed(t *testing.T) {
	srv := kdsTestServer(t)
	for fetch, want := range map[string]struct {
		signer string
		file   string
		lines  []string
	}{
		"milan":       {tee.AMDSignerVCEK, "amd-milan-cert_chain.pem", []string{"Milan"}},
		"Milan,genoa": {tee.AMDSignerVCEK, "amd-milan-genoa-cert_chain.pem", []string{"Milan", "Genoa"}},
		"genoa,turin": {tee.AMDSignerVLEK, "amd-genoa-turin-vlek-cert_chain.pem", []string{"Genoa", "Turin"}},
	} {
		out := t.TempDir()
		var stdout bytes.Buffer
		chain, err := amdChain(out, "", fetch, srv.URL, want.signer, "the chip's product", &stdout)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(out, want.file), chain)
		got, err := os.ReadFile(chain)
		require.NoError(t, err)
		infos, err := tee.VerifyAMDCertChains(got)
		require.NoError(t, err)
		said := ""
		for i, info := range infos {
			require.Equal(t, want.lines[i], info.Product)
			require.Equal(t, want.signer, info.Signer)
			said += "  AMD " + strings.ToUpper(want.signer) + " chain (the chip's product): " + chain + " (" + info.Product + "; ARK " + info.ARKFingerprintSHA256 + ", a root this build pins)\n"
		}
		require.Len(t, infos, len(want.lines))
		require.Equal(t, said, stdout.String())
	}
	out := t.TempDir()
	_, err := amdChain(out, "", "milan,", srv.URL, tee.AMDSignerVCEK, "the chip's product", io.Discard)
	require.ErrorContains(t, err, `unknown AMD product line ""`)
	left, err := os.ReadDir(out)
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestTeeFetchAMDChain_Refusals(t *testing.T) {
	srv := kdsTestServer(t)
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// Missing flags.
	require.Equal(t, 2, teeCmd([]string{"fetch-amd-chain", "--product", "milan"}, &stdout, &stderr))
	require.Equal(t, 2, teeCmd([]string{"fetch-amd-chain"}, &stdout, &stderr))
	require.Equal(t, 2, teeCmd(nil, &stdout, &stderr))
	require.Equal(t, 2, teeCmd([]string{"nonsense"}, &stdout, &stderr))
	require.Equal(t, 0, teeCmd([]string{"help"}, &stdout, &stderr))

	// A product line this build has no root for.
	stderr.Reset()
	out := filepath.Join(dir, "rome.pem")
	require.Equal(t, 1, teeCmd([]string{"fetch-amd-chain", "--product", "rome", "--out", out, "--kds-url", srv.URL}, &stdout, &stderr))
	require.Contains(t, stderr.String(), "unknown AMD product line")
	_, err := os.Stat(out)
	require.True(t, os.IsNotExist(err), "nothing is written on refusal")

	// The server answers the Milan path with the Genoa chain.
	stderr.Reset()
	out = filepath.Join(dir, "milan.pem")
	require.Equal(t, 1, teeCmd([]string{"fetch-amd-chain", "--product", "milan", "--out", out, "--kds-url", srv.URL + "/swapped"}, &stdout, &stderr))
	require.Contains(t, stderr.String(), "returned a Genoa chain for Milan")
	_, err = os.Stat(out)
	require.True(t, os.IsNotExist(err))

	// Unreachable.
	stderr.Reset()
	require.Equal(t, 1, teeCmd([]string{"fetch-amd-chain", "--product", "milan", "--out", out, "--kds-url", srv.URL + "/missing"}, &stdout, &stderr))
	require.Contains(t, stderr.String(), "fetch Milan vcek chain")
}
