// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func writeTEEConfig(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"tee": cfg})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "daemon.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func vcekLikeDER(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "SEV-VCEK"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestTeeCacheStatus_ReadsTheConfiguredCaches(t *testing.T) {
	dir := t.TempDir()
	vcek := filepath.Join(dir, "vcek-cache")
	if err := os.MkdirAll(vcek, 0o755); err != nil {
		t.Fatal(err)
	}
	chip := strings.Repeat("cd", 64)
	if err := os.WriteFile(filepath.Join(vcek, chip+"-15.der"), vcekLikeDER(t, time.Now().Add(400*24*time.Hour)), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeTEEConfig(t, dir, map[string]any{
		"provider": "gcp-sev-snp",
		"peer":     map[string]any{"provider": "gcp-sev-snp", "amd_cert_chain_path": filepath.Join(dir, "chain.pem"), "vcek_cache_dir": vcek},
	})

	var out, errOut bytes.Buffer
	if code := teeCmd([]string{"cache-status", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"vcek      current", chip + "-15.der", "SEV-VCEK", "TCB 15", "1 of 1 current", "the earliest expiry is"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}

	// --json: the entries as the tee package reports them.
	out.Reset()
	if code := teeCmd([]string{"cache-status", "--config", cfgPath, "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("json exit %d: %s", code, errOut.String())
	}
	var entries []map[string]any
	if err := json.Unmarshal(out.Bytes(), &entries); err != nil || len(entries) != 1 || entries[0]["kind"] != "vcek" || entries[0]["current"] != true {
		t.Fatalf("json entries: %v %s", err, out.String())
	}

	// An expired VCEK beside it: exit 1, named as such.
	if err := os.WriteFile(filepath.Join(vcek, chip+"-7.der"), vcekLikeDER(t, time.Now().Add(-time.Minute)), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := teeCmd([]string{"cache-status", "--config", cfgPath}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d with an expired VCEK: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "EXPIRED or unusable") || !strings.Contains(out.String(), "1 of 2 current") {
		t.Fatalf("expired VCEK not reported:\n%s", out.String())
	}
}

// The directories asked of are the ones the daemon's verifier writes: the
// manifests of a GPU's firmware among them, which the GPU's own policy names.
func TestTeeCacheStatus_AsksOfEveryCacheTheVerifierKeeps(t *testing.T) {
	cfg, err := loadTEEConfigFile(writeTEEConfig(t, t.TempDir(), map[string]any{"provider": "azure-cgpu", "peer": map[string]any{"provider": "azure-cgpu",
		"vcek_cache_dir": "/c/vcek", "pcs_cache_dir": "/c/pcs", "nras_cache_dir": "/c/nras",
		"gpu_policy": map[string]any{"evaluation": "own", "rim_cache_dir": "/c/rim", "nvidia_rim_root_path": "/c/root.pem"}}}))
	require.NoError(t, err)
	require.Equal(t, tee.CacheDirs{VCEK: "/c/vcek", PCS: "/c/pcs", NRAS: "/c/nras", RIM: "/c/rim", RIMRoot: "/c/root.pem"}, cfg.cacheDirs())
	cfg, err = loadTEEConfigFile(writeTEEConfig(t, t.TempDir(), map[string]any{"provider": "azure-cgpu", "peer": map[string]any{"provider": "azure-cgpu",
		"gpu_policy": map[string]any{"evaluation": "own", "nvidia_rim_root_path": "/c/root.pem"}}}))
	require.NoError(t, err)
	require.Equal(t, tee.CacheDirs{}, cfg.cacheDirs(), "a root alone is no cache")
	cfg, err = loadTEEConfigFile(writeTEEConfig(t, t.TempDir(), map[string]any{"provider": "gcp-sev-snp", "peer": map[string]any{"provider": "gcp-sev-snp", "vcek_cache_dir": "/c/vcek"}}))
	require.NoError(t, err)
	require.Equal(t, tee.CacheDirs{VCEK: "/c/vcek"}, cfg.cacheDirs())
}

func TestTeeCacheStatus_RefusesWhatItCannotRead(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	// No cache directory named at all.
	cfgPath := writeTEEConfig(t, dir, map[string]any{"provider": "simulated", "peer": map[string]any{"provider": "simulated"}})
	if code := teeCmd([]string{"cache-status", "--config", cfgPath}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "names no cache directory") {
		t.Fatalf("no cache dirs: exit %d: %s", code, errOut.String())
	}
	// A cache directory that is empty (or absent).
	errOut.Reset()
	cfgPath = writeTEEConfig(t, dir, map[string]any{"provider": "gcp-tdx", "peer": map[string]any{"provider": "gcp-tdx", "pcs_cache_dir": filepath.Join(dir, "pcs")}})
	if code := teeCmd([]string{"cache-status", "--config", cfgPath}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "the caches are empty") {
		t.Fatalf("empty cache: exit %d: %s", code, errOut.String())
	}
	// One that is there and closed to whoever asks is not empty.
	if os.Geteuid() != 0 {
		out.Reset()
		errOut.Reset()
		if err := os.Mkdir(filepath.Join(dir, "pcs"), 0); err != nil {
			t.Fatal(err)
		}
		if code := teeCmd([]string{"cache-status", "--config", cfgPath}, &out, &errOut); code != 1 || errOut.String() != "" ||
			!strings.Contains(out.String(), "unreadable: open "+filepath.Join(dir, "pcs")+": permission denied") || !strings.Contains(out.String(), "0 of 1 current") {
			t.Fatalf("closed cache: exit %d: %s%s", code, out.String(), errOut.String())
		}
	}
	// No --config.
	if code := teeCmd([]string{"cache-status"}, &out, &errOut); code != 2 {
		t.Fatalf("no --config: exit %d", code)
	}
	// A file that is not a configuration.
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte("{"), 0o600)
	if code := teeCmd([]string{"cache-status", "--config", bad}, &out, &errOut); code != 1 {
		t.Fatalf("bad config: exit %d", code)
	}
}

func TestTeePrefetch_RefusalsBeforeAnyHardwareIsTouched(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	run := func(cfg map[string]any) (int, string, string) {
		out.Reset()
		errOut.Reset()
		code := teeCmd([]string{"prefetch", "--config", writeTEEConfig(t, dir, cfg)}, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// A simulated TEE asks no vendor: nothing to do, not an error.
	if code, o, _ := run(map[string]any{"provider": "simulated", "peer": map[string]any{"provider": "simulated"}}); code != 0 || !strings.Contains(o, "nothing to prefetch") {
		t.Fatalf("simulated: exit %d: %s", code, o)
	}
	// This host's family and the peer's differ: prefetch runs on a host of the peer's family.
	if code, _, e := run(map[string]any{"provider": "gcp-sev-snp", "peer": map[string]any{"provider": "gcp-tdx", "pcs_cache_dir": dir}}); code != 1 || !strings.Contains(e, "this host is gcp-sev-snp and the peer is gcp-tdx") {
		t.Fatalf("families differ: exit %d: %s", code, e)
	}
	// auto off a confidential VM: the refusal names configfs-tsm, nothing else is tried.
	if code, _, e := run(map[string]any{"provider": "auto", "tsm_report_dir": dir, "peer": map[string]any{"provider": "gcp-sev-snp", "vcek_cache_dir": dir}}); code != 1 || !strings.Contains(e, "configfs-tsm") {
		t.Fatalf("auto off hardware: exit %d: %s", code, e)
	}
	// No cache directory to fill.
	if code, _, e := run(map[string]any{"provider": "gcp-sev-snp", "peer": map[string]any{"provider": "gcp-sev-snp", "amd_cert_chain_path": filepath.Join(dir, "chain.pem")}}); code != 1 || !strings.Contains(e, "vcek_cache_dir is not set") {
		t.Fatalf("no vcek cache: exit %d: %s", code, e)
	}
	if code, _, e := run(map[string]any{"provider": "gcp-tdx", "peer": map[string]any{"provider": "gcp-tdx"}}); code != 1 || !strings.Contains(e, "pcs_cache_dir is not set") {
		t.Fatalf("no pcs cache: exit %d: %s", code, e)
	}
	// The AMD chain file is missing: the refusal names fetch-amd-chain.
	if code, _, e := run(map[string]any{"provider": "gcp-sev-snp", "peer": map[string]any{"provider": "gcp-sev-snp", "amd_cert_chain_path": filepath.Join(dir, "missing.pem"), "vcek_cache_dir": dir}}); code != 1 || !strings.Contains(e, "fetch-amd-chain") {
		t.Fatalf("missing chain: exit %d: %s", code, e)
	}
	// A family prefetch does not cover.
	if code, _, e := run(map[string]any{"provider": "azure-cgpu", "peer": map[string]any{"provider": "azure-cgpu", "vcek_cache_dir": dir}}); code != 1 || !strings.Contains(e, "prefetch covers gcp-sev-snp, azure-sev-snp and gcp-tdx") {
		t.Fatalf("uncovered family: exit %d: %s", code, e)
	}
	// An Azure confidential VM is held to the same as Compute Engine's
	// SEV-SNP: a VCEK cache to fill and the AMD chain on disk.
	if code, _, e := run(map[string]any{"provider": "azure-sev-snp", "peer": map[string]any{"provider": "azure-sev-snp", "amd_cert_chain_path": filepath.Join(dir, "chain.pem")}}); code != 1 || !strings.Contains(e, "vcek_cache_dir is not set") {
		t.Fatalf("azure, no vcek cache: exit %d: %s", code, e)
	}
	if code, _, e := run(map[string]any{"provider": "azure-sev-snp", "peer": map[string]any{"provider": "azure-sev-snp", "amd_cert_chain_path": filepath.Join(dir, "missing.pem"), "vcek_cache_dir": dir}}); code != 1 || !strings.Contains(e, "fetch-amd-chain") {
		t.Fatalf("azure, missing chain: exit %d: %s", code, e)
	}
	// A setting the daemon does not have, or its peer's kind does not read, and
	// a peer the daemon's own verifier does not appraise.
	for want, peer := range map[string]map[string]any{
		`tee.peer: json: unknown field "min_reportd_tcb"`:                      {"min_reportd_tcb": 7},
		"tee.peer.csp_ids applies to aws-sev-snp only, not gcp-sev-snp":        {"csp_ids": []string{"CN=x"}},
		"tee.peer.verifier has a Verifier outside appraise the peer":           {"verifier": map[string]any{"mode": "rats", "url": "https://v.example"}},
		"the daemon's own verifier, whose caches prefetch fills, is not asked": {"verifier": map[string]any{"mode": "another"}},
		`tee.peer: json: unknown field "acept"`:                                {"verifier": map[string]any{"mode": "rats", "acept": []string{"warning"}}},
	} {
		peer["provider"], peer["amd_cert_chain_path"], peer["vcek_cache_dir"] = "gcp-sev-snp", filepath.Join(dir, "chain.pem"), dir
		if code, _, e := run(map[string]any{"provider": "gcp-sev-snp", "tsm_report_dir": dir, "peer": peer}); code != 1 || !strings.Contains(e, want) {
			t.Fatalf("want %q: exit %d: %s", want, code, e)
		}
	}
	// Nothing set.
	if code, _, e := run(map[string]any{"peer": map[string]any{"provider": "gcp-sev-snp"}}); code != 1 || !strings.Contains(e, "tee.provider is not set") {
		t.Fatalf("no provider: exit %d: %s", code, e)
	}
	if code, _, e := run(map[string]any{"provider": "gcp-sev-snp"}); code != 1 || !strings.Contains(e, "tee.peer.provider is not set") {
		t.Fatalf("no peer: exit %d: %s", code, e)
	}
	if code := teeCmd([]string{"prefetch"}, &out, &errOut); code != 2 {
		t.Fatalf("no --config: exit %d", code)
	}
}

// prefetch verifies this host's evidence as the daemon would verify its
// peer's: held to the policy tee.peer.sev_snp sets, or a host that policy
// accepts would be refused here, and one it refuses would fill a cache for
// nothing. Only the chips it names are the peer's own, and are not asked of
// this host. A policy the daemon would not start with is refused before any
// hardware is touched.
func TestTeePrefetch_HoldsThisHostToThePolicyForThePeersChip(t *testing.T) {
	dir := t.TempDir()
	chain := filepath.Join(dir, "amd-chain.pem")
	if err := os.WriteFile(chain, []byte("not read before the report"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, family := range []tee.Provider{tee.ProviderGCPSEVSNP, tee.ProviderAzureSEVSNP} {
		config := func(policy map[string]any) string {
			return writeTEEConfig(t, dir, map[string]any{"provider": string(family), "tsm_report_dir": dir, "tpm2_tools_dir": dir,
				"peer": map[string]any{"provider": string(family), "amd_cert_chain_path": chain, "vcek_cache_dir": dir, "sev_snp": policy}})
		}
		cfg, err := loadTEEConfigFile(config(map[string]any{"accept_without": []string{"AMD-SB-3059"}, "require_smt_disallowed": true,
			"tcb_floor": map[string]any{"bootloader": 4}, "chip_ids": []string{strings.Repeat("ab", 64)}}))
		require.NoError(t, err, family)
		spec, err := prefetchSpec(cfg, family)
		require.NoError(t, err, family)
		got := spec.GCPSEV.SEVSNP
		if family == tee.ProviderAzureSEVSNP {
			got = spec.AzureSEVSNP.SEVSNP
		}
		require.Equal(t, tee.SEVSNPPolicy{AcceptWithout: []string{"AMD-SB-3059"}, TCBFloor: &tee.SEVTCBFloor{BootLoader: 4}, RequireSMTDisallowed: true}, got, family)

		var out, errOut bytes.Buffer
		require.Equal(t, 1, teeCmd([]string{"prefetch", "--config", config(map[string]any{"accept_without": []string{"AMD-SB-1"}})}, &out, &errOut), family)
		require.Contains(t, errOut.String(), `sev_snp.accept_without[0]: "AMD-SB-1" is no bulletin of the table read`, family)

		// A field misspelt is refused, as the daemon refuses it: passed over,
		// it would hold this host to the default and say nothing.
		errOut.Reset()
		require.Equal(t, 1, teeCmd([]string{"prefetch", "--config", config(map[string]any{"acept_without": []string{"AMD-SB-3059"}})}, &out, &errOut), family)
		require.Contains(t, errOut.String(), `tee.peer: sev_snp: json: unknown field "acept_without"`, family)

		// No policy at all is the default one.
		cfg, err = loadTEEConfigFile(config(nil))
		require.NoError(t, err, family)
		spec, err = prefetchSpec(cfg, family)
		require.NoError(t, err, family)
		require.Equal(t, tee.SEVSNPPolicy{}, spec.GCPSEV.SEVSNP, family)
		require.Equal(t, tee.SEVSNPPolicy{}, spec.AzureSEVSNP.SEVSNP, family)
	}
}

// With what it needs, an Azure confidential VM's report is the one its
// vTPM holds, read with the tools the configuration names: off a vTPM, the
// refusal says so, and names where it looked.
func TestTeePrefetch_OnAzureTheReportIsTheOneTheVTPMHolds(t *testing.T) {
	dir, tools := t.TempDir(), t.TempDir()
	chain := filepath.Join(dir, "amd-chain.pem")
	if err := os.WriteFile(chain, []byte("not read before the report"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeTEEConfig(t, dir, map[string]any{"provider": "azure-sev-snp", "tpm2_tools_dir": tools,
		"peer": map[string]any{"provider": "azure-sev-snp", "amd_cert_chain_path": chain, "vcek_cache_dir": dir}})
	var out, errOut bytes.Buffer
	if code := teeCmd([]string{"prefetch", "--config", cfg}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "read the HCL report from the vTPM") || !strings.Contains(errOut.String(), tools) {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
}

func TestTeeHelp_ListsTheNewSubcommands(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := teeCmd([]string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"fetch-amd-chain", "prefetch", "cache-status"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help lacks %s:\n%s", want, out.String())
		}
	}
}
