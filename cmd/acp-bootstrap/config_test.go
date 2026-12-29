// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/exposure"
)

// minimalValidConfig is a loopback-only destination: the one shape that
// may run without TLS or caller authentication.
func minimalValidConfig() Config {
	c := DefaultConfig()
	c.TEE.Provider = "simulated"
	c.TEE.InsecureSimulation = true
	c.TEE.SeedPath = "/etc/acp/secrets/acp-bootstrap/tee_seed"
	c.SourceAuthority = SourceAuthorityConfig{KeyID: "authority-1", PublicKeyPath: "/etc/acp/secrets/authority.pub"}
	c.Crypto.Profile = string(kms.PolicyForThisProcess().Profile())
	return c
}

func strongToken() string { return strings.Repeat("a", exposure.MinBearerTokenLen) }

func requireValid(t *testing.T, c Config) {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func requireInvalid(t *testing.T, c Config, want string) {
	t.Helper()
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Validate: err = %v, want it to mention %q", err, want)
	}
}

func TestDecodeConfig_DefaultsAndStrictness(t *testing.T) {
	c, err := DecodeConfig(strings.NewReader(`{"source_authority":{"kid":"k","public_key_path":"/p"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.ListenAddress != "127.0.0.1:8443" || c.TEE.Provider != "" || c.Log.Level != "info" {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if _, err := DecodeConfig(strings.NewReader(`{"http":{"listen_adress":"0.0.0.0:1"}}`)); err == nil {
		t.Fatal("a misspelt field was accepted; operator typos must fail at startup")
	}
	for file, want := range map[string]string{
		`{"http":{"listen_address":"127.0.0.1:1","listen_address":"0.0.0.0:1"}}`: `the name "listen_address" is given twice in one object`,
		`{"tee":{"provider":"gcp-sev-snp"},"TEE":{"provider":"simulated"}}`:      `the name "TEE" is given twice in one object`,
		`{"log":{"level":"info"}} {}`:                                            "there is more after the end of the document",
	} {
		if _, err := DecodeConfig(strings.NewReader(file)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: err = %v, want %q", file, err, want)
		}
	}
	if _, err := LoadConfigFile(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("LoadConfigFile of a missing file succeeded")
	}
}

func TestValidate_LoopbackNeedsNoTLSOrToken(t *testing.T) {
	requireValid(t, minimalValidConfig())
	c := minimalValidConfig()
	c.HTTP.ListenAddress = "[::1]:8443"
	requireValid(t, c)
}

// --- fail-closed network exposure ------------------------------------

func TestValidate_NonLoopbackRequiresTLS(t *testing.T) {
	c := minimalValidConfig()
	c.HTTP.ListenAddress = "0.0.0.0:8443"
	c.HTTP.BearerToken = strongToken()
	requireInvalid(t, c, "http.tls.enabled required")
}

func TestValidate_NonLoopbackRequiresCallerAuthentication(t *testing.T) {
	c := minimalValidConfig()
	c.HTTP.ListenAddress = "10.0.0.5:8443"
	c.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: "/s.crt", ServerKey: "/s.key"}
	requireInvalid(t, c, "http.tls.client_cas or http.bearer_token(_file) required")
}

func TestValidate_NonLoopbackAcceptsMTLSOrStrongToken(t *testing.T) {
	base := minimalValidConfig()
	base.HTTP.ListenAddress = "0.0.0.0:8443"
	base.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: "/s.crt", ServerKey: "/s.key"}

	mtls := base
	mtls.HTTP.TLS.ClientCAs = "/ca.crt"
	requireValid(t, mtls)

	token := base
	token.HTTP.BearerToken = strongToken()
	requireValid(t, token)

	file := base
	file.HTTP.BearerTokenFile = "/etc/acp/secrets/acp-bootstrap/api_token"
	requireValid(t, file)
}

func TestValidate_ShortTokenRejectedBeyondLoopback(t *testing.T) {
	c := minimalValidConfig()
	c.HTTP.ListenAddress = "0.0.0.0:8443"
	c.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: "/s.crt", ServerKey: "/s.key"}
	c.HTTP.BearerToken = "hunter2"
	requireInvalid(t, c, "too short")

	loop := minimalValidConfig()
	loop.HTTP.BearerToken = "hunter2" // loopback: any token is extra, not required
	requireValid(t, loop)
}

func TestValidate_TokenSourcesAreExclusive(t *testing.T) {
	c := minimalValidConfig()
	c.HTTP.BearerToken = strongToken()
	c.HTTP.BearerTokenFile = "/token"
	requireInvalid(t, c, "set only one of bearer_token and bearer_token_file")
}

func TestValidate_TLSMaterial(t *testing.T) {
	c := minimalValidConfig()
	c.HTTP.TLS.Enabled = true
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "server_cert required") || !strings.Contains(err.Error(), "server_key required") {
		t.Fatalf("Validate(TLS without material): %v", err)
	}
	c = minimalValidConfig()
	c.HTTP.TLS.ClientCAs = "/ca.crt"
	requireInvalid(t, c, "client_cas set but http.tls.enabled=false")
}

func TestValidate_ReportsEveryProblem(t *testing.T) {
	c := Config{HTTP: HTTPConfig{ListenAddress: "no-port"}, Health: HealthConfig{ListenAddress: "nope"}, Log: LogConfig{Level: "loud", Format: "xml"}}
	err := c.Validate()
	if err == nil {
		t.Fatal("an empty config validated")
	}
	for _, want := range []string{
		"http.listen_address invalid", "tee.provider required", "tee.workload_descriptor required",
		"source_authority.kid required", "source_authority.public_key_path required",
		"health.listen_address invalid", `log.level "loud" invalid`, `log.format "xml" invalid`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("punch-list lacks %q:\n%v", want, err)
		}
	}
	c = minimalValidConfig()
	c.HTTP.ListenAddress = ""
	requireInvalid(t, c, "http.listen_address or http.listen_vsock_port required")
}

// A vsock listener — the only way into a Nitro enclave (ADR 0036) — is
// exposed like a non-loopback address: TLS and client authentication.
func TestValidate_VsockListener(t *testing.T) {
	vsockCfg := func() Config {
		c := minimalValidConfig()
		c.HTTP.ListenAddress = ""
		c.HTTP.ListenVsockPort = 5005
		c.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: "server.crt", ServerKey: "server.key", ClientCAs: "ca.crt"}
		return c
	}
	if err := vsockCfg().Validate(); err != nil {
		t.Fatalf("a vsock listener with TLS and mTLS is valid: %v", err)
	}

	c := vsockCfg()
	c.HTTP.ListenAddress = "127.0.0.1:8443"
	requireInvalid(t, c, "set only one of listen_address and listen_vsock_port")

	c = vsockCfg()
	c.HTTP.ListenVsockPort = 0xFFFFFFFF
	requireInvalid(t, c, "VMADDR_PORT_ANY")

	c = vsockCfg()
	c.HTTP.TLS = TLSServerConfig{}
	requireInvalid(t, c, "http.tls.enabled required: listen_vsock_port 5005 is not loopback")

	c = vsockCfg()
	c.HTTP.TLS.ClientCAs = ""
	requireInvalid(t, c, "http.tls.client_cas or http.bearer_token(_file) required: listen_vsock_port 5005")

	c = vsockCfg()
	c.HTTP.TLS.ClientCAs = ""
	c.HTTP.BearerToken = "short"
	requireInvalid(t, c, "http.bearer_token too short for non-loopback listen_vsock_port 5005")
}

func TestValidate_TEEProvider(t *testing.T) {
	c := minimalValidConfig()
	c.TEE.Provider = "my-own-enclave"
	requireInvalid(t, c, "tee.provider invalid")

	c = minimalValidConfig()
	c.TEE.Provider = ""
	requireInvalid(t, c, "tee.provider required")

	c = minimalValidConfig()
	c.TEE.SeedPath = ""
	requireInvalid(t, c, "tee.seed_path required when tee.provider=simulated")

	// The simulator runs only when the config says it is insecure.
	c = minimalValidConfig()
	c.TEE.InsecureSimulation = false
	requireInvalid(t, c, "set tee.insecure_simulation=true")

	c = minimalValidConfig()
	c.TEE.TSMReportDir = "/sys/kernel/config/tsm/report"
	requireInvalid(t, c, "tee.tsm_report_dir applies to gcp-sev-snp and gcp-tdx only")

	// Real SEV-SNP: the chip signs; there is no seed to configure, and
	// nothing to acknowledge.
	c = minimalValidConfig()
	c.TEE.Provider = "gcp-sev-snp"
	c.TEE.SeedPath = ""
	c.TEE.InsecureSimulation = false
	requireValid(t, c)
	c.TEE.SeedPath = "/etc/acp/tee_seed"
	requireInvalid(t, c, "tee.seed_path applies to the simulated provider only")
	c.TEE.SeedPath = ""
	c.TEE.InsecureSimulation = true
	requireInvalid(t, c, "tee.insecure_simulation applies to the simulated provider only")

	// A family this build does not have is refused as any unknown name is.
	c = minimalValidConfig()
	c.TEE.Provider = "azure-sgx"
	requireInvalid(t, c, "tee.provider invalid")
	requireInvalid(t, c, `unknown provider "azure-sgx"`)
}

// TestDecodeConfig_EnclaveDefaultsYield: the listen addresses' defaults
// are a networked host's; a file that names a vsock port, or aws-nitro,
// gets no address it did not write, and one it wrote is judged as written.
func TestDecodeConfig_EnclaveDefaultsYield(t *testing.T) {
	decode := func(s string) Config {
		t.Helper()
		c, err := DecodeConfig(strings.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := decode(`{"http":{"listen_vsock_port":5000},"tee":{"provider":"aws-nitro"}}`)
	if c.HTTP.ListenAddress != "" || c.Health.ListenAddress != "" {
		t.Fatalf("the defaults did not yield: http %q, health %q", c.HTTP.ListenAddress, c.Health.ListenAddress)
	}
	c = decode(`{"http":{"listen_vsock_port":5000,"listen_address":"0.0.0.0:8443"},"tee":{"provider":"aws-nitro"},"health":{"listen_address":"127.0.0.1:8444"}}`)
	if c.HTTP.ListenAddress != "0.0.0.0:8443" || c.Health.ListenAddress != "127.0.0.1:8444" {
		t.Fatalf("what the file wrote must stand: http %q, health %q", c.HTTP.ListenAddress, c.Health.ListenAddress)
	}
	requireInvalid(t, func() Config { c := nitroConfig(); c.HTTP.ListenAddress = "0.0.0.0:8443"; return c }(), "set only one of listen_address and listen_vsock_port")
	c = decode(`{"tee":{"provider":"gcp-sev-snp"}}`)
	if c.HTTP.ListenAddress != "127.0.0.1:8443" || c.Health.ListenAddress != "127.0.0.1:8444" {
		t.Fatalf("a networked host keeps the defaults: http %q, health %q", c.HTTP.ListenAddress, c.Health.ListenAddress)
	}
	// The enclave's whole configuration, as the kit writes it, without a
	// listen_address and without a health section, validates.
	c = decode(`{"http":{"listen_vsock_port":5000,"bearer_token_file":"/run/vg/keys/token",
	  "tls":{"enabled":true,"server_cert":"/etc/vg/tls/server.crt","server_key":"/run/vg/keys/server.key","client_cas":"/etc/vg/tls/ca.crt"}},
	  "tee":{"provider":"aws-nitro","workload_descriptor":"acp-bootstrap-nitro-v1","secret_files_vsock_port":7000,
	  "aws_kms":{"key_arn":"arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab","kms_vsock_port":8000,"imds_vsock_port":8002}},
	  "source_authority":{"kid":"k","public_key_path":"/etc/vg/authority.pem"},
	  "genome":{"bundle_dir":"/run/vg/bundles","restore_dir":"/run/vg/restored"},
	  "log":{"level":"info","format":"json","vsock_port":7001}}`)
	requireValid(t, c)
}

// nitroConfig is a Nitro enclave's configuration as the image carries it
// (ADR 0036): the API on a vsock port, TLS with client certificates, no
// health listener, the key files from the parent, KMS and the instance
// metadata service through the parent's forwarders, the log to the parent.
func nitroConfig() Config {
	c := minimalValidConfig()
	c.TEE.Provider = "aws-nitro"
	c.TEE.SeedPath, c.TEE.InsecureSimulation = "", false
	c.TEE.AWSKMS = &AWSKMSConfig{KeyARN: "arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", KMSVsockPort: 8000, IMDSVsockPort: 8002}
	c.TEE.SecretFilesVsockPort = 7000
	c.HTTP.ListenAddress, c.HTTP.ListenVsockPort = "", 5000
	c.HTTP.TLS = TLSServerConfig{Enabled: true, ServerCert: "/etc/vg/tls/server.crt", ServerKey: "/run/vg/keys/server.key", ClientCAs: "/etc/vg/tls/ca.crt"}
	c.Health.ListenAddress = ""
	c.Log.VsockPort = 7001
	return c
}

// TestValidate_Nitro holds a Nitro enclave's configuration to what an
// enclave is: vsock only, no health listener, the key files from the
// parent, KMS through the parent, the ports apart and off nitro-cli's.
func TestValidate_Nitro(t *testing.T) {
	requireValid(t, nitroConfig())
	c := nitroConfig()
	c.Log.VsockPort = 0
	requireValid(t, c)

	for name, tc := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"a TCP listener":        {func(c *Config) { c.HTTP.ListenVsockPort, c.HTTP.ListenAddress = 0, "0.0.0.0:8443" }, "http.listen_vsock_port required (an enclave has no network interface"},
		"a health listener":     {func(c *Config) { c.Health.ListenAddress = "127.0.0.1:8444" }, `health.listen_address must be "" (an enclave has no network interface, not even loopback)`},
		"no key files' port":    {func(c *Config) { c.TEE.SecretFilesVsockPort = 0 }, "tee.secret_files_vsock_port required"},
		"no KMS":                {func(c *Config) { c.TEE.AWSKMS = nil }, "tee.aws_kms required"},
		"a bad key ARN":         {func(c *Config) { c.TEE.AWSKMS.KeyARN = "arn:aws:kms:us-east-2:111122223333:alias/x" }, "tee.aws_kms.key_arn"},
		"no IMDS port":          {func(c *Config) { c.TEE.AWSKMS.IMDSVsockPort = 0 }, "tee.aws_kms.kms_vsock_port and tee.aws_kms.imds_vsock_port required"},
		"nitro-cli's port":      {func(c *Config) { c.TEE.AWSKMS.KMSVsockPort = 9000 }, "tee.aws_kms.kms_vsock_port 9000 is the parent's port nitro-cli receives the enclave's boot heartbeat on"},
		"two forwarders on one": {func(c *Config) { c.Log.VsockPort = 7000 }, "are the same vsock port 7000"},
		"VMADDR_PORT_ANY":       {func(c *Config) { c.TEE.SecretFilesVsockPort = 0xFFFFFFFF }, "tee.secret_files_vsock_port 4294967295 is VMADDR_PORT_ANY"},
		"a TPM sealer":          {func(c *Config) { c.TEE.Sealer = "tpm2" }, "a Nitro enclave has no TPM"},
		"a seed":                {func(c *Config) { c.TEE.SeedPath = "/etc/seed" }, "apply to the simulated provider only"},
		"configfs-tsm":          {func(c *Config) { c.TEE.TSMReportDir = "/sys/kernel/config/tsm/report" }, "tee.tsm_report_dir does not apply to aws-nitro"},
		"no TLS":                {func(c *Config) { c.HTTP.TLS = TLSServerConfig{} }, "http.tls.enabled required: listen_vsock_port 5000 is not loopback"},
	} {
		t.Run(name, func(t *testing.T) {
			c := nitroConfig()
			tc.mutate(&c)
			requireInvalid(t, c, tc.want)
		})
	}

	// The Nitro sections mean nothing elsewhere.
	for name, mutate := range map[string]func(*Config){
		"aws_kms":                 func(c *Config) { c.TEE.AWSKMS = &AWSKMSConfig{} },
		"secret_files_vsock_port": func(c *Config) { c.TEE.SecretFilesVsockPort = 7000 },
		"log.vsock_port":          func(c *Config) { c.Log.VsockPort = 7001 },
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig()
			mutate(&c)
			requireInvalid(t, c, "apply to aws-nitro only")
		})
	}
}

func TestResolveSecrets(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	c := minimalValidConfig()
	if err := c.ResolveSecrets(); err != nil || c.HTTP.BearerToken != "" {
		t.Fatalf("no token file: err=%v token=%q", err, c.HTTP.BearerToken)
	}

	c.HTTP.ListenAddress = "0.0.0.0:8443"
	c.HTTP.BearerTokenFile = write("good", strongToken()+"\n")
	if err := c.ResolveSecrets(); err != nil || c.HTTP.BearerToken != strongToken() {
		t.Fatalf("token file: err=%v token=%q", err, c.HTTP.BearerToken)
	}

	c.HTTP.BearerToken = ""
	c.HTTP.BearerTokenFile = write("short", "hunter2")
	if err := c.ResolveSecrets(); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short token beyond loopback: %v", err)
	}
	c.HTTP.BearerTokenFile = write("empty", "\n")
	if err := c.ResolveSecrets(); err == nil {
		t.Fatal("an empty token file was accepted")
	}
}

func TestHTTPTimeouts(t *testing.T) {
	var h HTTPConfig
	if h.ReadHeaderTimeout() != 5*time.Second || h.WriteTimeout() != 30*time.Second {
		t.Fatalf("defaults: %v %v", h.ReadHeaderTimeout(), h.WriteTimeout())
	}
	h = HTTPConfig{ReadHeaderTimeoutSeconds: 2, WriteTimeoutSeconds: 9}
	if h.ReadHeaderTimeout() != 2*time.Second || h.WriteTimeout() != 9*time.Second {
		t.Fatalf("overrides: %v %v", h.ReadHeaderTimeout(), h.WriteTimeout())
	}
}

// --- genome restore ----------------------------------------------------

func TestValidate_GenomeRestoreDirectories(t *testing.T) {
	c := minimalValidConfig()
	c.Genome = GenomeConfig{BundleDir: "/var/lib/vg/bundles", RestoreDir: "/var/lib/vg/restored", RescanSeconds: 2}
	requireValid(t, c)

	for name, tc := range map[string]struct {
		g    GenomeConfig
		want string
	}{
		"bundles only":      {GenomeConfig{BundleDir: "/var/lib/vg/bundles"}, "genome.restore_dir required"},
		"restores only":     {GenomeConfig{RestoreDir: "/var/lib/vg/restored"}, "genome.bundle_dir required"},
		"relative":          {GenomeConfig{BundleDir: "bundles", RestoreDir: "/var/lib/vg/restored"}, "must be an absolute path"},
		"same directory":    {GenomeConfig{BundleDir: "/var/lib/vg", RestoreDir: "/var/lib/vg/"}, "separate directories"},
		"restores inside":   {GenomeConfig{BundleDir: "/var/lib/vg", RestoreDir: "/var/lib/vg/restored"}, "separate directories"},
		"bundles inside":    {GenomeConfig{BundleDir: "/var/lib/vg/restored/b", RestoreDir: "/var/lib/vg/restored"}, "separate directories"},
		"negative interval": {GenomeConfig{BundleDir: "/a", RestoreDir: "/b", RescanSeconds: -1}, "rescan_seconds"},
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig()
			c.Genome = tc.g
			requireInvalid(t, c, tc.want)
		})
	}

	// Sibling directories that share a name prefix are separate.
	c.Genome = GenomeConfig{BundleDir: "/var/lib/vg/b", RestoreDir: "/var/lib/vg/bb"}
	requireValid(t, c)
}

func TestValidate_GenomeGate(t *testing.T) {
	c := minimalValidConfig()
	c.Genome = GenomeConfig{BundleDir: "/var/lib/vg/bundles", RestoreDir: "/var/lib/vg/restored", Gate: &GateConfig{
		Command: []string{"python3", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/b"},
		Env:     []string{"PYTHONPATH=/opt/vg"}, Atol: 1e-2, Rtol: 1e-3, TimeoutSeconds: 600, Required: true,
	}}
	requireValid(t, c)
	gc := gateConfig(c.Genome.Gate)
	if gc.Timeout != 600*time.Second || gc.Tolerance.Atol != 1e-2 || !gc.Required {
		t.Fatalf("gate config not carried over: %+v", gc)
	}
	if gateConfig(&GateConfig{Command: []string{"x"}}).Timeout != 1800*time.Second || gateConfig(nil) != nil {
		t.Fatal("gate defaults")
	}

	for name, tc := range map[string]struct {
		g    GateConfig
		want string
	}{
		"no command":   {GateConfig{}, "genome.gate.command required"},
		"blank":        {GateConfig{Command: []string{" "}}, "genome.gate.command required"},
		"negative tol": {GateConfig{Command: []string{"x"}, Atol: -1}, "must not be negative"},
		"bad env":      {GateConfig{Command: []string{"x"}, Env: []string{"NOEQUALS"}}, "not KEY=VALUE"},
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig()
			g := tc.g
			c.Genome = GenomeConfig{BundleDir: "/a", RestoreDir: "/b", Gate: &g}
			requireInvalid(t, c, tc.want)
		})
	}
}

// genome.after_restore (ADR 0041): one command after a restore whose gate
// passed, and refused without a required gate.
func TestValidate_GenomeAfterRestore(t *testing.T) {
	gate := &GateConfig{Command: []string{"door", "{genome}"}, Required: true}
	c := minimalValidConfig()
	c.Genome = GenomeConfig{BundleDir: "/var/lib/vg/bundles", RestoreDir: "/var/lib/vg/restored", Gate: gate, AfterRestore: &AfterRestoreConfig{
		Command: []string{"/usr/local/bin/go-on", "{genome}", "{bundle}", "{generation}"}, Env: []string{"UNIT=acp-workload"}, TimeoutSeconds: 90,
	}}
	requireValid(t, c)
	ac := afterRestoreConfig(c.Genome.AfterRestore)
	if ac.Timeout != 90*time.Second || len(ac.Command) != 4 || len(ac.Env) != 1 {
		t.Fatalf("after-restore config not carried over: %+v", ac)
	}
	if afterRestoreConfig(nil) != nil {
		t.Fatal("no section, no command")
	}

	for name, tc := range map[string]struct {
		gate *GateConfig
		a    AfterRestoreConfig
		want string
	}{
		"no command":        {gate, AfterRestoreConfig{}, "genome.after_restore.command required"},
		"blank":             {gate, AfterRestoreConfig{Command: []string{" "}}, "genome.after_restore.command required"},
		"negative timeout":  {gate, AfterRestoreConfig{Command: []string{"x"}, TimeoutSeconds: -1}, "must not be negative"},
		"bad env":           {gate, AfterRestoreConfig{Command: []string{"x"}, Env: []string{"NOEQUALS"}}, "not KEY=VALUE"},
		"no gate":           {nil, AfterRestoreConfig{Command: []string{"x"}}, "needs genome.gate with required set"},
		"gate not required": {&GateConfig{Command: []string{"door"}}, AfterRestoreConfig{Command: []string{"x"}}, "needs genome.gate with required set"},
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig()
			a := tc.a
			c.Genome = GenomeConfig{BundleDir: "/a", RestoreDir: "/b", Gate: tc.gate, AfterRestore: &a}
			requireInvalid(t, c, tc.want)
		})
	}
}

// tee.provider "auto" (ADR 0025): accepted for the destination's own
// provider and resolved from configfs-tsm at load.
func TestTEEConfig_Auto(t *testing.T) {
	c := DefaultConfig()
	c.TEE.Provider = "auto"
	c.TEE.SeedPath = ""
	c.TEE.InsecureSimulation = false
	if err := c.Validate(); err != nil && (strings.Contains(err.Error(), "tee.provider") || strings.Contains(err.Error(), "tee.seed_path")) {
		t.Fatalf("auto refused for the destination's own provider: %v", err)
	}
	tc := TEEConfig{Provider: "auto", TSMReportDir: t.TempDir()}
	if err := tc.ResolveAuto(); err == nil || !strings.Contains(err.Error(), "configfs-tsm") {
		t.Fatalf("ResolveAuto off a confidential VM: %v", err)
	}
	if _, err := buildTEEProducer(TEEConfig{Provider: "auto", TSMReportDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "configfs-tsm") {
		t.Fatalf("buildTEEProducer with auto off a confidential VM: %v", err)
	}
}

// tee.sealer (ADR 0025): auto by default, tee or tpm2 by choice,
// anything else refused.
func TestTEEConfig_SealerMode(t *testing.T) {
	c := DefaultConfig()
	if c.TEE.SealerMode() != tee.SealerModeAuto {
		t.Fatalf("default sealer mode %q, want auto", c.TEE.SealerMode())
	}
	c.TEE.Sealer = "tpm2"
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "tee.sealer") {
		t.Fatalf("tpm2 refused: %v", err)
	}
	if c.TEE.SealerMode() != tee.SealerModeTPM2 {
		t.Fatalf("sealer mode %q, want tpm2", c.TEE.SealerMode())
	}
	c.TEE.Sealer = "hsm"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tee.sealer \"hsm\"") {
		t.Fatalf("an unknown sealer was not refused: %v", err)
	}
}
