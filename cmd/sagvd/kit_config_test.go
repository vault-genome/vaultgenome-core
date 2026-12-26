// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// The fleet-ring kit writes a custodian's configuration for the family of
// its machine's chip (scripts/hardware-test/fleet-ring/custodian.sh,
// config), before its escrow is made and after. A workstation's run is of
// simulated chips, and a configuration this program refuses for a family of
// real ones would be found on machines that are paid for: every family the
// kit's machines are of is written here, and the program takes each.
func TestFleetRingKit_ItsCustodiansConfigurationIsTakenForEveryFamily(t *testing.T) {
	script, err := filepath.Abs("../../scripts/hardware-test/fleet-ring/custodian.sh")
	require.NoError(t, err)
	for _, family := range []string{"simulated", "gcp-sev-snp", "gcp-sev-snp-vtpm", "aws-sev-snp", "azure-sev-snp"} {
		for with, name := range map[string]string{"no": "sagvd-provision.json", "yes": "sagvd.json"} {
			t.Run(family+", with the custodian's part: "+with, func(t *testing.T) {
				// What the operator put beside it, and what its chip was read
				// to be of, before its configuration is written.
				home := t.TempDir()
				require.NoError(t, os.Mkdir(filepath.Join(home, "transport"), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(home, "transport", "api_token"), []byte("the deployment's token\n"), 0o600))
				require.NoError(t, os.WriteFile(filepath.Join(home, "chain"), []byte("amd-genoa-cert_chain.pem\n"), 0o600))
				cmd := exec.Command("bash", script, "config", with)
				cmd.Dir = home
				cmd.Env = append(os.Environ(), "VG_KID=custodian-3", "VG_BIN="+home, "VG_TEE="+family, "VG_ADDR=203.0.113.9",
					"VG_PORTS=9443 9080 9081 8444 8445", "VG_RESERVE=yes")
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
				cfg, err := LoadConfigFile(filepath.Join(home, name))
				require.NoError(t, err)
				require.NoError(t, cfg.Validate())
				require.Equal(t, with == "yes", cfg.CrossCloud.Custody.ListenAddress != "")
			})
		}
	}
}

// Every machine of the ring verifies the others by a registry the kit
// builds of what they printed of themselves (anchors.py, verifiers.py):
// here a custodian and a server of each family of the stage's three clouds,
// as real machines of each printed themselves on the quorum kit's record,
// the two on Azure on hosts of two generations of AMD's processors.
// The program reads it whole: an entry of every family, held to what its
// machines measure and to the chain of each of their chips.
func TestFleetRingKit_TheRegistryOfThreeCloudsIsRead(t *testing.T) {
	kit, err := filepath.Abs("../../scripts/hardware-test")
	require.NoError(t, err)
	home := t.TempDir()
	write := func(path string, v any) {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, raw, 0o600))
	}
	var machines []string
	measured, boots := map[tee.Provider]string{}, map[tee.Provider]string{}
	for _, c := range []struct{ machine, product, server string }{{"custodian-1", "milan", "milan"}, {"custodian-2", "milan", "milan"}, {"custodian-3", "genoa", "milan"}} {
		var printed struct {
			Kind        tee.Provider `json:"tee_provider"`
			Measurement string       `json:"tee_measurement_hex"`
			VTPM        struct {
				Digest string `json:"pcr_digest_hex"`
			} `json:"vtpm"`
			AWS struct {
				CSPID string `json:"csp_id"`
			} `json:"aws_sev_snp"`
		}
		raw, err := os.ReadFile(filepath.Join(kit, "authority-quorum/evidence/three-clouds/20261128T183822Z", c.machine, "identity.json"))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &printed))
		measured[printed.Kind], boots[printed.Kind] = printed.Measurement, printed.VTPM.Digest
		// The custodian, and beside it a server of the same family of chip as
		// `acp-bootstrap identity -fleet` prints it, with what its vTPM
		// measured of the boot.
		custodian, server := filepath.Join(home, c.machine), filepath.Join(home, "server-of-"+c.machine)
		write(filepath.Join(custodian, "identity.json"), json.RawMessage(raw))
		write(filepath.Join(server, "identity.json"), map[string]string{"tee": string(printed.Kind), "measurement_hex": printed.Measurement, "csp_id": printed.AWS.CSPID})
		write(filepath.Join(server, "boot.json"), json.RawMessage(raw))
		require.NoError(t, os.WriteFile(filepath.Join(custodian, "product"), []byte(c.product+"\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(server, "product"), []byte(c.server+"\n"), 0o600))
		machines = append(machines, custodian, server)
	}
	// The AMD chains the runner gives every machine (run.sh, step 1).
	for name, from := range map[string]string{
		"amd-milan-cert_chain.pem":      filepath.Join(kit, "gcp-sev-snp/keybind-evidence/20260913T222343Z/kds-vcek-cert_chain.pem"),
		"amd-milan-vlek-cert_chain.pem": filepath.Join(kit, "aws-sev-snp/evidence/20261029T164825Z/guest/amd-milan-vlek-cert_chain.pem"),
		"amd-genoa-cert_chain.pem":      "../../internal/shared/tee/testdata/amd/kds-Genoa-cert_chain.pem",
	} {
		raw, err := os.ReadFile(from)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(home, name), raw, 0o600))
	}
	python := func(args ...string) {
		cmd := exec.Command("python3", append([]string{"-I"}, args...)...)
		cmd.Env = append(os.Environ(), "VG_GCE_PROJECT=the-project")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	anchors, registry, allow := filepath.Join(home, "anchors.json"), filepath.Join(home, "verifiers.json"), filepath.Join(home, "allow.json")
	python(append([]string{filepath.Join(kit, "fleet-ring/anchors.py"), anchors}, machines...)...)
	python(filepath.Join(kit, "fleet-ring/verifiers.py"), anchors, home, registry, allow)

	specs, err := tee.LoadRegistrySpecs(registry, false)
	require.NoError(t, err)
	_, err = tee.NewRegistry(specs)
	require.NoError(t, err)
	require.Len(t, specs, 3)
	for _, s := range specs {
		require.Equal(t, measured[s.Provider], hex.EncodeToString(s.Spec.ExpectedMeasurement), "%s", s.Provider)
	}
	of := tee.Anchors(specs)
	lines := func(chains []byte) (lines []string) {
		infos, err := tee.VerifyAMDCertChains(chains)
		require.NoError(t, err)
		for _, i := range infos {
			lines = append(lines, i.Product+" "+i.Signer)
		}
		return lines
	}
	require.Equal(t, []string{"Milan vcek"}, lines(of(tee.ProviderGCPSEVSNPVTPM).GCPSEVVTPM.SEV.AMDRootPEM))
	require.Equal(t, []string{"Milan vlek"}, lines(of(tee.ProviderAWSSEVSNP).AWSSEVSNP.SEV.AMDRootPEM))
	require.Equal(t, []string{"Genoa vcek", "Milan vcek"}, lines(of(tee.ProviderAzureSEVSNP).AzureSEVSNP.AMDRootPEM))
	require.Equal(t, []string{"CN=cc-us-east-2.amazonaws.com"}, of(tee.ProviderAWSSEVSNP).AWSSEVSNP.CSPIDs)
	require.Equal(t, boots[tee.ProviderGCPSEVSNPVTPM], hex.EncodeToString(of(tee.ProviderGCPSEVSNPVTPM).GCPSEVVTPM.AcceptablePCRDigests[0]))
	require.Equal(t, boots[tee.ProviderAzureSEVSNP], hex.EncodeToString(of(tee.ProviderAzureSEVSNP).AzureSEVSNP.AcceptablePCRDigests[0]))
}
