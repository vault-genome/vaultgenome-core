// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// stubRelease is a bin directory with the three binaries provision runs,
// as shell scripts that record their arguments and answer what the real
// ones answer: keygen writes the files the configurations name, identity
// prints a measurement of the family's length, seal-keys lists what it
// sealed. The test reads the record afterwards.
func stubRelease(t *testing.T, measurementBytes int, identityProvider string) (binDir, record string) {
	t.Helper()
	return stubReleaseBoot(t, measurementBytes, identityProvider, "cafe")
}

// stubReleaseBoot is stubRelease whose identity prints boot as the vTPM's
// PCR digest.
func stubReleaseBoot(t *testing.T, measurementBytes int, identityProvider, boot string) (binDir, record string) {
	pcrs := ""
	if tee.QuotesTheBoot(tee.Provider(identityProvider)) {
		pcrs = tee.TPMBootPCRsWithoutIMA
	}
	return stubReleaseBootPCRs(t, measurementBytes, identityProvider, boot, pcrs)
}

// stubReleaseBootPCRs is stubReleaseBoot with the PCR selection the
// identity says its vTPM quoted (empty: the identity does not say).
func stubReleaseBootPCRs(t *testing.T, measurementBytes int, identityProvider, boot, pcrs string) (binDir, record string) {
	t.Helper()
	return stubReleaseSaying(t, measurementBytes, identityProvider, `"vtpm":{`+vtpmPCRsJSON(pcrs)+`"pcr_digest_hex":"`+boot+`"}`)
}

// stubReleaseSaying is stubRelease whose identity says that of its platform
// besides the measurement: members of its JSON.
func stubReleaseSaying(t *testing.T, measurementBytes int, identityProvider, platform string) (binDir, record string) {
	t.Helper()
	binDir = t.TempDir()
	record = filepath.Join(binDir, "calls.log")
	m := strings.Repeat("ab", measurementBytes)
	keygen := `#!/bin/sh
echo "keygen $*" >> ` + record + `
out=""; while [ $# -gt 0 ]; do case "$1" in -out) out="$2"; shift;; esac; shift; done
mkdir -p "$out/sagvd/tls" "$out/acp-compute/tls" "$out/shared/tls"
for f in sagvd/api_token sagvd/tee_seed sagvd/authority_signing_seed sagvd/audit_signing_seed sagvd/peer_worker_pubkey sagvd/tls/server.crt sagvd/tls/server.key \
         acp-compute/tee_seed acp-compute/worker_signing_seed acp-compute/peer_vault_pubkey acp-compute/tls/client.crt acp-compute/tls/client.key shared/sealing.key shared/workers.json shared/tls/ca.crt; do
  echo "secret-$f" > "$out/$f"
done
echo "the-bearer-token-0123456789abcdef" > "$out/sagvd/api_token"
`
	daemon := func(name string) string {
		return `#!/bin/sh
echo "` + name + ` $*" >> ` + record + `
case "$1" in
  identity) printf '%s\n' '{"tee_provider":"` + identityProvider + `","tee_measurement_hex":"` + m + `","sealer":"stub","audit_kid":"sagvd-audit-demo","audit_public_key_pem":"-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----\n","authority_kid":"sagvd-authority-demo",` + platform + `}' ;;
  escrow-provision) printf '%s\n' '{}' ;;
  seal-keys) printf '%s\n' '{"tee":"` + identityProvider + `","measurement_hex":"` + m + `","sealer":"stub","sealed":[{"name":"keys.one","path":"/x"},{"name":"keys.two","path":"/y"}]}' ;;
  *) echo "unknown $1" >&2; exit 2 ;;
esac
`
	}
	for name, body := range map[string]string{"acp-keygen": keygen, "sagvd": daemon("sagvd"), "acp-compute": daemon("acp-compute")} {
		require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755))
	}
	return binDir, record
}

// vtpmPCRsJSON is the identity's "pcrs" member for a selection, or nothing.
func vtpmPCRsJSON(pcrs string) string {
	if pcrs == "" {
		return ""
	}
	return `"pcrs":["` + pcrs + `"],`
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var v map[string]any
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func TestProvision_SimulatedDeploymentEndToEnd(t *testing.T) {
	binDir, record := stubRelease(t, 32, "simulated")
	out := filepath.Join(t.TempDir(), "deploy")
	var stdout, stderr bytes.Buffer
	code := provisionCmd([]string{"--out", out, "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation",
		"--door-command", "/opt/door", "--door-command", "--flag", "--vault-listen", "127.0.0.1:19443", "--max-sessions", "3"}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	require.NotContains(t, stdout.String(), "the-bearer-token", "the REST token is never printed")

	calls, err := os.ReadFile(record)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	require.Len(t, lines, 5)
	require.Contains(t, lines[0], "keygen -out "+filepath.Join(out, "secrets")+" -private -quiet")
	require.Contains(t, lines[1], "sagvd identity -config "+filepath.Join(out, "sagvd.json"))
	require.Contains(t, lines[2], "acp-compute identity -config "+filepath.Join(out, "acp-compute.json"))
	require.Contains(t, lines[3], "sagvd seal-keys -config")
	require.Contains(t, lines[4], "acp-compute seal-keys -config")

	sagvd := readJSON(t, filepath.Join(out, "sagvd.json"))
	teeCfg := sagvd["tee"].(map[string]any)
	require.Equal(t, "simulated", teeCfg["provider"])
	require.Equal(t, true, teeCfg["insecure_simulation"])
	require.Equal(t, filepath.Join(out, "secrets", "sagvd", "tee_seed"), teeCfg["seed_path"])
	peer := teeCfg["peer"].(map[string]any)
	require.Equal(t, "simulated", peer["provider"])
	require.Equal(t, filepath.Join(out, "pins", "worker.measurement"), peer["measurement_path"])
	require.Equal(t, filepath.Join(out, "secrets", "sagvd", "peer_worker_pubkey"), peer["public_key_path"])
	require.Equal(t, "127.0.0.1:19443", sagvd["vault"].(map[string]any)["listen_address"])
	require.EqualValues(t, 3, sagvd["runtime"].(map[string]any)["max_sessions"])
	require.Equal(t, filepath.Join(out, "queue", "sagvd-jobs.db"), sagvd["queue"].(map[string]any)["path"])
	// A bounded deployment (ADR 0027): segments of 100 000 events or a
	// day, finished jobs kept thirty days.
	require.Equal(t, float64(100000), sagvd["audit"].(map[string]any)["segment_events"])
	require.Equal(t, float64(86400), sagvd["audit"].(map[string]any)["segment_max_age_seconds"])
	require.Equal(t, float64(30*86400), sagvd["queue"].(map[string]any)["retain_finished_seconds"])
	worker := readJSON(t, filepath.Join(out, "acp-compute.json"))
	require.Equal(t, "127.0.0.1:19443", worker["vault"].(map[string]any)["address"])
	door := worker["genome"].(map[string]any)["door"].(map[string]any)
	require.Equal(t, []any{"/opt/door", "--flag"}, door["command"])
	require.Equal(t, filepath.Join(out, "pins", "vault.measurement"), worker["tee"].(map[string]any)["peer"].(map[string]any)["measurement_path"])
	require.Equal(t, filepath.Join(out, "secrets", "acp-compute", "sealing.key"), worker["keys"].(map[string]any)["session_sealing"].(map[string]any)["material_path"], "the worker seals its own copy")
	wk, err := os.ReadFile(filepath.Join(out, "secrets", "acp-compute", "sealing.key"))
	require.NoError(t, err)
	sk, _ := os.ReadFile(filepath.Join(out, "secrets", "shared", "sealing.key"))
	require.Equal(t, sk, wk)

	pin, err := os.ReadFile(filepath.Join(out, "pins", "vault.measurement"))
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("ab", 32), hex.EncodeToString(pin), "the pin is what identity printed, raw")
	token, err := os.ReadFile(filepath.Join(out, "operator", "api_token"))
	require.NoError(t, err)
	require.Contains(t, string(token), "the-bearer-token")
	auditPub, err := os.ReadFile(filepath.Join(out, "operator", "audit_public_key.pem"))
	require.NoError(t, err)
	require.Contains(t, string(auditPub), "BEGIN PUBLIC KEY")

	res := readJSON(t, filepath.Join(out, "provision.json"))
	require.Equal(t, "vault-genome/acpctl-provision/v1", res["schema"])
	require.Equal(t, "simulated", res["peer_provider"])
	require.Equal(t, strings.Repeat("ab", 32), res["vault"].(map[string]any)["measurement_hex"])
	require.Equal(t, "cafe", res["worker"].(map[string]any)["vtpm_pcr_digest_hex"])
	require.Equal(t, []any{"keys.one", "keys.two"}, res["sealed"].(map[string]any)["sagvd"])
	require.Len(t, res["configs_sha256"].(map[string]any), 2)
	next := res["next"].([]any)
	require.Contains(t, next[0], "sagvd -config")
	for _, f := range []string{"sagvd.json", "acp-compute.json", "provision.json", filepath.Join("operator", "api_token")} {
		st, err := os.Stat(filepath.Join(out, f))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), st.Mode().Perm(), f)
	}
}

func TestProvision_HardwareFamilyPinsTheChainAndTheMeasurement(t *testing.T) {
	binDir, record := stubRelease(t, 48, "gcp-sev-snp")
	out := filepath.Join(t.TempDir(), "deploy")
	chain := filepath.Join(t.TempDir(), "amd-milan-cert_chain.pem")
	require.NoError(t, os.WriteFile(chain, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), 0o644))
	var stdout, stderr bytes.Buffer
	code := provisionCmd([]string{"--out", out, "--bin-dir", binDir, "--provider", "gcp-sev-snp", "--amd-cert-chain", chain,
		"--door-python", "/opt/vg/bin/python3", "--base-model", "/opt/base", "--worker-package", "/opt/worker", "--sealer", "tpm2", "--skip-seal"}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	sagvd := readJSON(t, filepath.Join(out, "sagvd.json"))
	teeCfg := sagvd["tee"].(map[string]any)
	require.Equal(t, "gcp-sev-snp", teeCfg["provider"])
	require.Equal(t, "tpm2", teeCfg["sealer"])
	require.Nil(t, teeCfg["seed_path"], "no seed for a hardware family")
	require.Nil(t, teeCfg["vtpm_quote_pcrs"], "the selection is the Azure families'")
	require.Nil(t, teeCfg["vtpm_seal_pcrs"])
	peer := teeCfg["peer"].(map[string]any)
	require.Equal(t, chain, peer["amd_cert_chain_path"])
	require.Equal(t, filepath.Join(out, "vcek-cache"), peer["vcek_cache_dir"])
	require.Nil(t, peer["public_key_path"])
	worker := readJSON(t, filepath.Join(out, "acp-compute.json"))
	door := worker["genome"].(map[string]any)["door"].(map[string]any)
	require.Equal(t, []any{"/opt/vg/bin/python3", "-m", "vg_genome", "door", "--stdin-genome", "--base", "/opt/base", "--device", "cpu"}, door["command"])
	require.Equal(t, []any{"PYTHONPATH=/opt/worker", "TOKENIZERS_PARALLELISM=false"}, door["env"])
	pin, err := os.ReadFile(filepath.Join(out, "pins", "worker.measurement"))
	require.NoError(t, err)
	require.Len(t, pin, 48)
	calls, _ := os.ReadFile(record)
	require.NotContains(t, string(calls), "seal-keys", "--skip-seal leaves the sealing to the operator")
	res := readJSON(t, filepath.Join(out, "provision.json"))
	next := res["next"].([]any)
	require.Contains(t, next[0], "sagvd seal-keys -config")
	require.Equal(t, chain, res["amd_cert_chain"])
}

// On EC2 the launch measurement is that of AWS's firmware, the same for every
// customer: each side pins the provider whose key signs the other's reports as
// well, from the identity (ADR 0038). One that does not name it is not pinned
// without it.
func TestProvision_EC2PinsEachSidesProvider(t *testing.T) {
	const ohio = "CN=cc-us-east-2.amazonaws.com"
	chain := filepath.Join(t.TempDir(), "amd-milan-vlek-cert_chain.pem")
	require.NoError(t, os.WriteFile(chain, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), 0o644))
	named := `"aws_sev_snp":{"csp_id":"` + ohio + `"}`
	provision := func(worker, authority string) (out, stdout, stderr string, code int) {
		binDir, record := stubReleaseSaying(t, 48, "aws-sev-snp", worker)
		sagvd := filepath.Join(binDir, "sagvd")
		says, err := os.ReadFile(sagvd)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(sagvd, bytes.Replace(says, []byte(worker), []byte(authority), 1), 0o755))
		out = filepath.Join(t.TempDir(), "deploy")
		var said, told bytes.Buffer
		code = provisionCmd([]string{"--out", out, "--bin-dir", binDir, "--provider", "aws-sev-snp", "--amd-cert-chain", chain,
			"--door-python", "/opt/vg/bin/python3", "--base-model", "/opt/base", "--worker-package", "/opt/worker"}, &said, &told)
		calls, err := os.ReadFile(record)
		require.NoError(t, err)
		require.Equal(t, code == 0, strings.Contains(string(calls), "seal-keys"), "nothing is sealed where a side is not pinned")
		return out, said.String(), told.String(), code
	}
	out, stdout, stderr, code := provision(named, named)
	require.Zero(t, code, stderr)
	for _, name := range []string{"sagvd.json", "acp-compute.json"} {
		peer := readJSON(t, filepath.Join(out, name))["tee"].(map[string]any)["peer"].(map[string]any)
		require.Equal(t, "aws-sev-snp", peer["provider"], name)
		require.Equal(t, []any{ohio}, peer["csp_ids"], name)
		require.Nil(t, peer["pcr_digests"], name)
	}
	require.Contains(t, stdout, "sagvd pins acp-compute's provider: "+ohio)
	require.Contains(t, stdout, "acp-compute pins sagvd's provider: "+ohio)
	require.Contains(t, stdout, "there is no copy but the sealed ones", "whoever provisions is told while they can still keep one")
	res := readJSON(t, filepath.Join(out, "provision.json"))
	for key, path := range res["configs"].(map[string]any) {
		raw, err := os.ReadFile(path.(string))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		require.Equal(t, hex.EncodeToString(sum[:]), res["configs_sha256"].(map[string]any)[key], "the digest of %s as it stands", key)
	}

	for _, one := range []struct{ worker, authority, whose string }{
		{`"aws_sev_snp":{}`, named, "acp-compute's"}, {`"vtpm":{}`, named, "acp-compute's"}, {named, `"aws_sev_snp":{}`, "sagvd's"},
	} {
		_, _, stderr, code = provision(one.worker, one.authority)
		require.Equal(t, 1, code)
		require.Contains(t, stderr, one.whose+" identity: no aws_sev_snp.csp_id")
	}
}

// A configuration that has no place for what is to be pinned is told of, and
// stays as it is.
func TestPinPeer_NoPlaceForThePin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sagvd.json")
	for _, cfg := range []string{`{}`, `{"tee":{}}`, `{"tee":{"peer":null}}`} {
		require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
		var stdout bytes.Buffer
		err := pinPeer(&provisionResult{}, "sagvd", path, tee.ProviderAWSSEVSNP, &provisionedSide{VLEKCSPID: "CN=cc-us-east-2.amazonaws.com"}, "acp-compute's", &stdout)
		require.EqualError(t, err, path+": no tee.peer to pin the provider in", cfg)
		require.Empty(t, stdout.String())
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, cfg, string(raw))
	}
}

// Under Azure's paravisor the launch measurement says nothing of the OS:
// each side pins the other's boot as well, from the identity, in place of
// the placeholder the configurations start with (ADR 0037).
func TestProvision_AzurePinsEachSidesBoot(t *testing.T) {
	boot := strings.Repeat("5e", 32)
	binDir, _ := stubReleaseBoot(t, 48, "azure-sev-snp", boot)
	out := filepath.Join(t.TempDir(), "deploy")
	chain := filepath.Join(t.TempDir(), "amd-genoa-cert_chain.pem")
	require.NoError(t, os.WriteFile(chain, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), 0o644))
	args := []string{"--out", out, "--bin-dir", binDir, "--provider", "azure-sev-snp", "--amd-cert-chain", chain,
		"--door-python", "/opt/vg/bin/python3", "--base-model", "/opt/base", "--worker-package", "/opt/worker", "--skip-seal"}
	var stdout, stderr bytes.Buffer
	require.Equal(t, 0, provisionCmd(args, &stdout, &stderr), stderr.String())
	for _, name := range []string{"sagvd.json", "acp-compute.json"} {
		teeCfg := readJSON(t, filepath.Join(out, name))["tee"].(map[string]any)
		peer := teeCfg["peer"].(map[string]any)
		require.Equal(t, "azure-sev-snp", peer["provider"], name)
		require.Equal(t, []any{boot}, peer["pcr_digests"], name)
		// The boot without IMA's PCR 10, quoted and sealed under (ADR 0037,
		// amendment of 2026-10-28): a pin or a seal over PCR 10 does not
		// hold across a restart on the images Azure ships.
		require.Equal(t, tee.TPMBootPCRsWithoutIMA, teeCfg["vtpm_quote_pcrs"], name)
		require.Equal(t, tee.TPMBootPCRsWithoutIMA, teeCfg["vtpm_seal_pcrs"], name)
	}
	require.Contains(t, stdout.String(), "boot PCRs, quoted and sealed: "+tee.TPMBootPCRsWithoutIMA+" (IMA's PCR 10 left out")
	require.Contains(t, stdout.String(), "sagvd pins acp-compute's boot: "+boot)
	require.Contains(t, stdout.String(), "acp-compute pins sagvd's boot: "+boot)
	res := readJSON(t, filepath.Join(out, "provision.json"))
	require.Equal(t, tee.TPMBootPCRsWithoutIMA, res["worker"].(map[string]any)["vtpm_pcrs"], "the record says which PCRs the worker's vTPM quoted")
	require.Equal(t, tee.TPMBootPCRsWithoutIMA, res["vault"].(map[string]any)["vtpm_pcrs"])
	for key, path := range res["configs"].(map[string]any) {
		raw, err := os.ReadFile(path.(string))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		require.Equal(t, hex.EncodeToString(sum[:]), res["configs_sha256"].(map[string]any)[key], "the digest of %s as it stands", key)
	}
	require.Equal(t, boot, res["worker"].(map[string]any)["vtpm_pcr_digest_hex"])

	// A daemon that quoted another selection than its configuration names
	// — one that predates tee.vtpm_quote_pcrs for its family quotes its
	// default — is refused: the pin would be a digest over PCRs the
	// operator did not choose, PCR 10 among them.
	binDir, _ = stubReleaseBootPCRs(t, 48, "azure-sev-snp", boot, tee.DefaultTPMQuotePCRs)
	stdout.Reset()
	stderr.Reset()
	args[1], args[3] = filepath.Join(t.TempDir(), "deploy"), binDir
	require.Equal(t, 1, provisionCmd(args, &stdout, &stderr))
	require.Contains(t, stderr.String(), "sagvd identity: its vTPM quoted "+tee.DefaultTPMQuotePCRs+", not the "+tee.TPMBootPCRsWithoutIMA+" its configuration names (tee.vtpm_quote_pcrs)")
	require.Contains(t, stderr.String(), "predates the selection")

	// An identity that does not say what it quoted is taken at its digest.
	binDir, _ = stubReleaseBootPCRs(t, 48, "azure-sev-snp", boot, "")
	stdout.Reset()
	stderr.Reset()
	args[1], args[3] = filepath.Join(t.TempDir(), "deploy"), binDir
	require.Equal(t, 0, provisionCmd(args, &stdout, &stderr), stderr.String())
	require.Nil(t, readJSON(t, filepath.Join(args[1], "provision.json"))["worker"].(map[string]any)["vtpm_pcrs"])

	// An identity whose vTPM digest is not a digest pins nothing.
	for _, none := range []string{"cafe", boot + "zz"} {
		binDir, _ = stubReleaseBoot(t, 48, "azure-sev-snp", none)
		stdout.Reset()
		stderr.Reset()
		args[1], args[3] = filepath.Join(t.TempDir(), "deploy"), binDir
		require.Equal(t, 1, provisionCmd(args, &stdout, &stderr))
		require.Contains(t, stderr.String(), `vtpm.pcr_digest_hex "`+none+`" is not a 32-byte digest`)
	}
}

// A flag about a chip that nothing would read — the AMD chain of a chip that is
// not AMD's, Intel's cache for one that is not Intel's, a second way to one
// chain, an address nothing is fetched from — is refused on each host of a
// deployment, before anything is written.
func TestProvision_RefusesAChainNothingReads(t *testing.T) {
	chain := filepath.Join(t.TempDir(), "chain.pem")
	require.NoError(t, os.WriteFile(chain, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), 0o644))
	amd := map[tee.Provider]bool{tee.ProviderGCPSEVSNP: true, tee.ProviderAWSSEVSNP: true, tee.ProviderAzureSEVSNP: true, tee.ProviderGCPTDX: false, tee.ProviderSimulated: false}
	for chip, isAMD := range amd {
		// Of the other side's chip, with this host's of another kind, and of this host's.
		for flag, o := range map[string]provisionOptions{"--amd-cert-chain": {amdCertChain: chain}, "--fetch-amd-chain": {fetchAMDChain: "genoa"}} {
			for host := range amd {
				err := o.chainFlags(chip, host)
				if isAMD {
					require.NoError(t, err, "%s, peer %s, host %s", flag, chip, host)
				} else {
					require.ErrorContains(t, err, "the other side's chip: "+flag+" applies to gcp-sev-snp, ", "%s, peer %s, host %s", flag, chip, host)
				}
			}
		}
		for flag, o := range map[string]provisionOptions{"--own-amd-chain": {ownAMDCertChain: chain}, "--fetch-own-amd-chain": {fetchOwnAMDChain: "genoa"}} {
			for peer := range amd {
				err := o.chainFlags(peer, chip)
				if isAMD {
					require.NoError(t, err, "%s, peer %s, host %s", flag, peer, chip)
				} else {
					require.ErrorContains(t, err, "this host's chip: "+flag+" applies to gcp-sev-snp, ", "%s, peer %s, host %s", flag, peer, chip)
				}
			}
		}
		intel := provisionOptions{pcsCacheDir: "/pcs"}.chainFlags(chip, chip)
		if chip == tee.ProviderGCPTDX {
			require.NoError(t, intel)
		} else {
			require.ErrorContains(t, intel, "the other side's chip: --pcs-cache-dir applies to gcp-tdx only, not "+string(chip))
		}
		require.NoError(t, provisionOptions{}.chainFlags(chip, chip))
	}
	milan := tee.ProviderGCPSEVSNP
	for want, o := range map[string]provisionOptions{
		"--amd-cert-chain names the chain and --fetch-amd-chain fetches it":    {amdCertChain: chain, fetchAMDChain: "milan"},
		"--own-amd-chain names the chain and --fetch-own-amd-chain fetches it": {ownAMDCertChain: chain, fetchOwnAMDChain: "milan"},
		"--kds-url says where a chain is fetched from, and none is to be":      {amdCertChain: chain, ownAMDCertChain: chain, kdsURL: "https://kds.example"},
	} {
		require.ErrorContains(t, o.chainFlags(milan, milan), want)
	}
	for _, o := range []provisionOptions{{fetchAMDChain: "milan", kdsURL: "https://kds.example"}, {fetchOwnAMDChain: "milan", kdsURL: "https://kds.example"}} {
		require.NoError(t, o.chainFlags(milan, milan))
	}

	// On each host, before anything is written; and the host that joins has no
	// such flag: the chain comes to it in the bundle. The authority's worker may
	// be of another kind than its own host.
	binDir, _ := stubRelease(t, 48, "gcp-tdx")
	host := []string{"--bin-dir", binDir, "--provider", "gcp-tdx"}
	for _, form := range []struct {
		cmd  func([]string, io.Writer, io.Writer) int
		args []string
		rc   int
		want string
	}{
		{provisionAuthorityCmd, []string{"--worker-provider", "gcp-sev-snp", "--amd-cert-chain", chain, "--own-amd-chain", chain, "--skip-seal"}, 1, "this host's chip: --own-amd-chain applies to"},
		{provisionAuthorityCmd, []string{"--worker-provider", "gcp-sev-snp", "--amd-cert-chain", chain, "--pcs-cache-dir", "/pcs", "--skip-seal"}, 1, "the other side's chip: --pcs-cache-dir applies to"},
		{provisionCmd, []string{"--amd-cert-chain", chain, "--door-command", "/opt/door", "--skip-seal"}, 1, "the other side's chip: --amd-cert-chain applies to"},
		{provisionAuthorityCmd, []string{"--worker-provider", "gcp-tdx", "--own-amd-chain", chain, "--skip-seal"}, 1, "this host's chip: --own-amd-chain applies to"},
		{provisionAuthorityCmd, []string{"--worker-provider", "gcp-tdx", "--fetch-amd-chain", "genoa", "--skip-seal"}, 1, "the other side's chip: --fetch-amd-chain applies to"},
		{provisionJoinCmd, []string{"--bundle", chain, "--amd-cert-chain", chain}, 2, "flag provided but not defined: -amd-cert-chain"},
	} {
		out := filepath.Join(t.TempDir(), "refused")
		var stdout, stderr bytes.Buffer
		require.Equal(t, form.rc, form.cmd(append(append([]string{"--out", out}, host...), form.args...), &stdout, &stderr), stderr.String())
		require.Contains(t, stderr.String(), form.want)
		require.NoDirExists(t, out)
	}
}

// The bulletins a peer's chip is accepted without are the operator's word:
// --accept-without puts them into the configuration of the daemon that
// verifies the peer, on each host of a deployment, and into no other field
// of the policy. Without the flag nothing is written, and the verifier's
// defaults hold the chip to every bulletin (ADR 0033).
func TestProvision_NamesTheBulletinsAPeerIsAcceptedWithout(t *testing.T) {
	boot := strings.Repeat("5e", 32)
	binDir, _ := stubReleaseBoot(t, 48, "azure-sev-snp", boot)
	chain := filepath.Join(t.TempDir(), "amd-genoa-cert_chain.pem")
	require.NoError(t, os.WriteFile(chain, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), 0o644))
	door := []string{"--door-command", "/opt/door", "--skip-seal"}
	policyIn := func(out, config string) any {
		return readJSON(t, filepath.Join(out, config))["tee"].(map[string]any)["peer"].(map[string]any)["sev_snp"]
	}
	run := func(cmd func([]string, io.Writer, io.Writer) int, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		require.Equal(t, 0, cmd(args, &stdout, &stderr), stderr.String())
	}
	want := map[string]any{"accept_without": []any{"AMD-SB-3059", "AMD-SB-3061"}}

	// Both daemons on one host.
	host := []string{"--bin-dir", binDir, "--provider", "azure-sev-snp", "--amd-cert-chain", chain}
	out := filepath.Join(t.TempDir(), "both")
	run(provisionCmd, append(append([]string{"--out", out, "--accept-without", "AMD-SB-3059,AMD-SB-3061"}, host...), door...)...)
	require.Equal(t, want, policyIn(out, "sagvd.json"))
	require.Equal(t, want, policyIn(out, "acp-compute.json"))
	out = filepath.Join(t.TempDir(), "defaults")
	run(provisionCmd, append(append([]string{"--out", out}, host...), door...)...)
	require.Nil(t, policyIn(out, "sagvd.json"))
	require.Nil(t, policyIn(out, "acp-compute.json"))

	// Two hosts: each names what it accepts its own peer without.
	authority := filepath.Join(t.TempDir(), "authority")
	run(provisionAuthorityCmd, append([]string{"--out", authority, "--worker-provider", "azure-sev-snp", "--own-amd-chain", chain, "--skip-seal", "--accept-without", "AMD-SB-3059,AMD-SB-3061"}, host...)...)
	require.Equal(t, want, policyIn(authority, "sagvd.json"))
	bundle := filepath.Join(authority, "worker-bundle.tar")
	for _, tc := range []struct {
		flags []string
		want  any
	}{{nil, nil}, {[]string{"--accept-without", "AMD-SB-3059,AMD-SB-3061"}, want}} {
		worker := filepath.Join(t.TempDir(), "worker")
		run(provisionJoinCmd, append(append([]string{"--out", worker, "--bin-dir", binDir, "--provider", "azure-sev-snp", "--bundle", bundle}, door...), tc.flags...)...)
		require.Equal(t, tc.want, policyIn(worker, "acp-compute.json"))
	}

	// The flag is for a peer of any family whose reports an AMD chip signs.
	for family, takes := range map[tee.Provider]bool{tee.ProviderGCPSEVSNP: true, tee.ProviderAWSSEVSNP: true, tee.ProviderAzureSEVSNP: true,
		tee.ProviderGCPTDX: false, tee.ProviderSimulated: false} {
		policy, err := provisionOptions{acceptWithout: "AMD-SB-3059"}.peerPolicy(family)
		require.Equal(t, takes, err == nil && policy != nil, "%s: %v", family, err)
	}

	// A name the table does not know, and a peer no bulletin of AMD's speaks
	// of, are refused before anything is written.
	for want, args := range map[string][]string{
		`--accept-without: sev_snp.accept_without[1]: "AMD-SB-1" is no bulletin of the table read`: append([]string{"--accept-without", "AMD-SB-3059,AMD-SB-1"}, host...),
		`sev_snp.accept_without[1]: "" is no bulletin`:                                             append([]string{"--accept-without", "AMD-SB-3059,"}, host...),
		`--accept-without names bulletins on AMD's chips, and the peer is gcp-tdx`:                 {"--accept-without", "AMD-SB-3059", "--bin-dir", binDir, "--provider", "gcp-tdx"},
		`--accept-without names bulletins on AMD's chips, and the peer is simulated`:               {"--accept-without", "AMD-SB-3059", "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation"},
	} {
		out := filepath.Join(t.TempDir(), "refused")
		var stdout, stderr bytes.Buffer
		require.Equal(t, 1, provisionCmd(append(append([]string{"--out", out}, args...), door...), &stdout, &stderr))
		require.Contains(t, stderr.String(), want)
		require.NoDirExists(t, out)
	}
}

// With the console on, the deployment names its listener, the stop list the
// first owner will hold, and an escrow key made by sagvd so that it can receive a
// model; the operator key is not written here.
func TestProvision_WithConsole(t *testing.T) {
	binDir, record := stubRelease(t, 32, "simulated")
	out := filepath.Join(t.TempDir(), "deploy")
	var stdout, stderr bytes.Buffer
	rc := provisionCmd([]string{"--out", out, "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation", "--console-listen", "0.0.0.0:9444",
		"--door-python", "/bin/sh", "--base-model", t.TempDir(), "--worker-package", t.TempDir()}, &stdout, &stderr)
	require.Equal(t, 0, rc, stderr.String())
	cfg := readJSON(t, filepath.Join(out, "sagvd.json"))
	console, _ := cfg["console"].(map[string]any)
	require.Equal(t, "0.0.0.0:9444", console["listen_address"])
	stop, _ := cfg["operator_stop"].(map[string]any)
	require.NotEmpty(t, stop["public_key_path"])
	require.NoFileExists(t, stop["public_key_path"].(string))
	genome, _ := cfg["genome"].(map[string]any)
	require.Contains(t, genome["key_escrow_path"], "escrow.sealed")
	calls, err := os.ReadFile(record)
	require.NoError(t, err)
	require.Contains(t, string(calls), "sagvd escrow-provision")

	// Without the flag nothing of it is there.
	binDir, _ = stubRelease(t, 32, "simulated")
	plain := filepath.Join(t.TempDir(), "deploy")
	rc = provisionCmd([]string{"--out", plain, "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation",
		"--door-python", "/bin/sh", "--base-model", t.TempDir(), "--worker-package", t.TempDir()}, &stdout, &stderr)
	require.Equal(t, 0, rc, stderr.String())
	cfg = readJSON(t, filepath.Join(plain, "sagvd.json"))
	require.NotContains(t, cfg, "console")
	require.NotContains(t, cfg, "operator_stop")
}

func TestProvision_Refusals(t *testing.T) {
	binDir, _ := stubRelease(t, 32, "simulated")
	base := func(extra ...string) []string {
		return append([]string{"--out", filepath.Join(t.TempDir(), "d"), "--bin-dir", binDir, "--door-command", "/opt/door"}, extra...)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"simulated without the flag":     {base("--provider", "simulated"), "--insecure-simulation"},
		"the GPU family":                 {base("--provider", "azure-cgpu", "--insecure-simulation"), "runbook"},
		"an unknown family":              {base("--provider", "mainframe"), "--provider"},
		"a simulated peer of hardware":   {base("--provider", "gcp-sev-snp", "--peer-provider", "simulated", "--insecure-simulation", "--amd-cert-chain", "/nonexistent"), "both sides are simulated or neither"},
		"a SEV-SNP peer without a chain": {base("--provider", "gcp-sev-snp"), "AMD chain"},
		"an auto peer":                   {base("--provider", "simulated", "--insecure-simulation", "--peer-provider", "auto"), "cannot be auto"},
		"a bad sealer":                   {base("--provider", "simulated", "--insecure-simulation", "--sealer", "hsm"), "--sealer"},
		"no door":                        {[]string{"--out", filepath.Join(t.TempDir(), "d"), "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation"}, "door"},
		"no out":                         {[]string{"--provider", "simulated"}, "required"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := provisionCmd(tc.args, &stdout, &stderr)
			require.NotEqual(t, 0, code)
			require.Contains(t, stderr.String(), tc.want)
		})
	}
	t.Run("a missing binary", func(t *testing.T) {
		empty := t.TempDir()
		var stdout, stderr bytes.Buffer
		code := provisionCmd([]string{"--out", filepath.Join(t.TempDir(), "d"), "--bin-dir", empty, "--provider", "simulated", "--insecure-simulation", "--door-command", "/opt/door"}, &stdout, &stderr)
		_ = code
		if !strings.Contains(stderr.String(), "was not found") {
			t.Skip("a release's binaries are on PATH on this machine; the lookup fell through to them")
		}
	})
	t.Run("a non-empty directory without --force", func(t *testing.T) {
		out := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(out, "something"), []byte("x"), 0o600))
		var stdout, stderr bytes.Buffer
		code := provisionCmd([]string{"--out", out, "--bin-dir", binDir, "--provider", "simulated", "--insecure-simulation", "--door-command", "/opt/door"}, &stdout, &stderr)
		require.Equal(t, 1, code)
		require.Contains(t, stderr.String(), "--force")
	})
	t.Run("an identity of another family is a warning on the record", func(t *testing.T) {
		otherBin, _ := stubRelease(t, 48, "gcp-tdx")
		chain := filepath.Join(t.TempDir(), "chain.pem")
		require.NoError(t, os.WriteFile(chain, []byte("x"), 0o644))
		out := filepath.Join(t.TempDir(), "d")
		var stdout, stderr bytes.Buffer
		code := provisionCmd([]string{"--out", out, "--bin-dir", otherBin, "--provider", "gcp-sev-snp", "--amd-cert-chain", chain, "--door-command", "/opt/door"}, &stdout, &stderr)
		require.Equal(t, 0, code, stderr.String())
		res := readJSON(t, filepath.Join(out, "provision.json"))
		warnings := res["vault"].(map[string]any)["warnings"].([]any)
		require.Contains(t, warnings[0], "attests as gcp-tdx")
	})
}

// A deployment goes into a directory of its own: not into one that holds
// something, nor into one of which that cannot be told.
func TestPrepareOut(t *testing.T) {
	t.Parallel()
	at := t.TempDir()
	out := filepath.Join(at, "deployment")
	got, err := prepareOut(provisionOptions{out: out}, "pins", "operator")
	require.NoError(t, err)
	require.Equal(t, out, got)
	require.DirExists(t, filepath.Join(out, "pins"))
	require.DirExists(t, filepath.Join(out, "operator"))
	_, err = prepareOut(provisionOptions{out: out}, "pins")
	require.ErrorContains(t, err, out+" exists and is not empty; pass --force to write into it")
	_, err = prepareOut(provisionOptions{out: out, force: true}, "more")
	require.NoError(t, err)
	require.DirExists(t, filepath.Join(out, "more"))

	loop := filepath.Join(at, "loop")
	require.NoError(t, os.Symlink(loop, loop))
	_, err = prepareOut(provisionOptions{out: loop})
	require.ErrorContains(t, err, "whether something is in "+loop+" already cannot be told: open ")
	if os.Geteuid() != 0 { // root lists every directory
		require.NoError(t, os.Chmod(out, 0o300))
		_, err = prepareOut(provisionOptions{out: out})
		require.NoError(t, os.Chmod(out, 0o700))
		require.ErrorIs(t, err, fs.ErrPermission)
	}
}
