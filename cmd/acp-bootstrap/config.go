// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/exposure"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Config is the on-disk JSON configuration for acp-bootstrap.
//
// Operators construct one config file per destination deployment.
// Defaults exist for almost every field — only the security-critical
// material paths must be specified.
type Config struct {
	// HTTP controls the cross-cloud listener (handshake + token
	// endpoints). At least ListenAddress is required.
	HTTP HTTPConfig `json:"http"`

	// TEE names the TEE this destination attests with.
	TEE TEEConfig `json:"tee"`

	// SourceAuthority points at the source authority's signing
	// public key. Loaded once at startup; the receiver verifies
	// every incoming handshake + token signature against it.
	SourceAuthority SourceAuthorityConfig `json:"source_authority"`

	// Custody, in place of SourceAuthority, makes this a destination that
	// takes a genome key only in custodians' shares and assembles it
	// itself (ADR 0042): the operator's signed failover policy names the
	// custodians — the key each signs under and the index of its shares —
	// the threshold, and this destination as its standby. It needs Genome:
	// such a destination restores, and tells the custodians which
	// generation it holds whole.
	Custody CustodyConfig `json:"custody,omitempty"`

	// Genome, when set, makes this destination restore the genomes
	// whose keys are released to it (ADR 0011). Omitted, the daemon only
	// receives keys.
	Genome GenomeConfig `json:"genome,omitempty"`

	// Health controls the /healthz and /readyz listener. Empty
	// disables it. It answers liveness only and exposes nothing else.
	Health HealthConfig `json:"health,omitempty"`

	// Log controls structured-logging format and verbosity.
	Log LogConfig `json:"log"`

	// Crypto is the cryptographic profile (ADR 0029): the KEM suites this
	// destination generates a handshake key under, chosen in the source's
	// order of preference from what the source offers. Omitted, the
	// general profile.
	Crypto CryptoConfig `json:"crypto,omitempty"`
}

// CryptoConfig is the deployment's cryptographic profile (ADR 0029): the
// KEM suites this destination generates a handshake key under, and the
// suites it accepts the source authority's signatures under (ADR 0031).
type CryptoConfig struct {
	// Profile is "general" (the default: X25519 written, every suite of
	// the build accepted), "fips" (P-384 written; P-384, ML-KEM-768 and
	// the MLKEM1024-P384 hybrid accepted — the primitives the Go
	// Cryptographic Module lists as approved) or "cnsa" (the
	// MLKEM1024-P384 hybrid only).
	Profile string `json:"profile,omitempty"`

	// KEMSuites narrows the profile's list to these suites, in this
	// order of preference (the first is written). Every name must be
	// one the profile accepts; a profile is never widened here.
	KEMSuites []string `json:"kem_suites,omitempty"`
}

// Policy returns the configuration as the policy the kms package applies.
func (c CryptoConfig) Policy() (kms.SuitePolicy, error) {
	return kms.NewSuitePolicyFromNames(c.Profile, c.KEMSuites)
}

// SignaturePolicy returns the profile's signature policy (ADR 0031): the
// suites this destination accepts the source authority's signatures
// under. The destination signs nothing under a suite of its own — its
// receipts are the chip's — so the profile's own pick stands.
func (c CryptoConfig) SignaturePolicy() (kms.SignaturePolicy, error) {
	return kms.NewSignaturePolicyFromNames(c.Profile, "")
}

// HTTPConfig controls the destination's HTTP listener.
type HTTPConfig struct {
	// ListenAddress is the host:port the daemon binds to accept
	// /v1/crosscloud/handshake and /v1/crosscloud/token requests.
	ListenAddress string `json:"listen_address"`

	// ListenVsockPort is the AF_VSOCK port to listen on instead of
	// ListenAddress: the only channel into a Nitro enclave, which has no
	// network interface at all (ADR 0036). The parent instance forwards
	// bytes to it and sees ciphertext. A vsock listener is exposed like a
	// non-loopback address: TLS and client authentication are required.
	ListenVsockPort uint32 `json:"listen_vsock_port,omitempty"`

	// BearerToken, if non-empty, is enforced on every incoming request by a
	// constant-time compare. It comes beside the source authority's
	// signatures on every payload, not in their place. On a non-loopback
	// listener without mTLS it is required and must be at least
	// exposure.MinBearerTokenLen characters.
	BearerToken string `json:"bearer_token,omitempty"`

	// BearerTokenFile is the path to a file holding the bearer token
	// (surrounding whitespace is trimmed). Prefer it over BearerToken
	// so the secret lives with the other key material rather than in
	// the config file. Mutually exclusive with BearerToken; resolved at
	// startup by ResolveSecrets().
	BearerTokenFile string `json:"bearer_token_file,omitempty"`

	// TLS configures the inbound TLS / mTLS material. Plain HTTP is
	// accepted only on a loopback listen address; Validate() refuses a
	// non-loopback listener without TLS.
	TLS TLSServerConfig `json:"tls,omitempty"`

	// ReadHeaderTimeoutSeconds bounds HTTP request header reads
	// (slow-loris defense). Defaults to 5s.
	ReadHeaderTimeoutSeconds int `json:"read_header_timeout_seconds,omitempty"`

	// WriteTimeoutSeconds bounds full response write duration.
	// Defaults to 30s.
	WriteTimeoutSeconds int `json:"write_timeout_seconds,omitempty"`
}

// TLSServerConfig holds the inbound TLS material for the HTTP
// listener. The listener speaks TLS 1.3 only. ClientCAs, when set,
// makes it require and verify a client certificate (mTLS).
type TLSServerConfig struct {
	Enabled    bool   `json:"enabled"`
	ServerCert string `json:"server_cert"`
	ServerKey  string `json:"server_key"`
	ClientCAs  string `json:"client_cas"`
}

// TEEConfig names the TEE this destination attests with.
type TEEConfig struct {
	// Provider is the TEE this host attests with: "gcp-sev-snp" (AMD SEV-SNP
	// through configfs-tsm, on any SEV-SNP guest with Linux 6.7 or later:
	// the chip signs), "gcp-sev-snp-vtpm", "aws-sev-snp", "gcp-tdx",
	// "azure-sev-snp", "azure-cgpu", "aws-nitro", "auto" or "simulated". The
	// family names "sev-snp" and "tdx" stand for gcp-sev-snp and gcp-tdx.
	// "auto" takes the family from the host when the file is loaded (ADR
	// 0025): the one the kernel's configfs-tsm serves or, under Azure's
	// paravisor, the one the vTPM's HCL report names. "simulated" signs with
	// a key read from SeedPath: it has no hardware isolation and is for
	// development and tests only. The provider is also the
	// destination_tee_kind every handshake must declare.
	Provider string `json:"provider"`

	// WorkloadDescriptor names this workload. The simulated provider hashes
	// it into its measurement; a hardware provider attests with the
	// measurement the hardware reports.
	WorkloadDescriptor string `json:"workload_descriptor"`

	// SeedPath is a 32-byte file holding the Ed25519 seed the simulated
	// provider signs Evidence with. Sensitive — chmod 0600. Simulated only.
	SeedPath string `json:"seed_path,omitempty"`

	// TSMReportDir overrides the configfs-tsm report directory (default
	// /sys/kernel/config/tsm/report). Not for the azure families, whose
	// report comes from the vTPM, nor for aws-nitro.
	TSMReportDir string `json:"tsm_report_dir,omitempty"`

	// InsecureSimulation must be true to run the simulated provider,
	// and only then: it says, in the config itself, that this
	// destination has no hardware isolation — its "Evidence" is signed
	// by a key read from a file — and is for development and tests.
	InsecureSimulation bool `json:"insecure_simulation,omitempty"`

	// Sealer is how the daemon seals its key files to this host (ADR 0025):
	// "auto" (the TEE's own key where it has one — SEV-SNP's derived key —
	// else the host's TPM 2.0, else the simulated key), "tee" (the TEE's own
	// key only; refused on TDX and Azure, which have none), "tpm2" (the
	// host's TPM 2.0 through tpm2-tools, whatever the TEE), or "both"
	// (SEV-SNP's derived key nested inside the TPM's sealed object, ADR
	// 0037: this chip and the boot the PCR policy names). Every sealed file
	// names the sealer it was made with.
	Sealer string `json:"sealer,omitempty"`

	// AutoResolvedFrom is set by ResolveAuto when Provider was "auto": the
	// configfs-tsm provider name the family was taken from (ADR 0025).
	// Not read from the file.
	AutoResolvedFrom string `json:"-"`

	// GPUAttestCommand is the command that obtains NVIDIA's signed
	// attestation tokens for a nonce, which is appended to it; azure-cgpu
	// requires it and no other family takes it. TPM2ToolsDir is where
	// tpm2-tools live (default PATH), for the families with a vTPM. AKHandle
	// is the vTPM handle of the HCL attestation key (default: found by its
	// public key), for azure-cgpu and azure-sev-snp.
	GPUAttestCommand []string `json:"gpu_attest_command,omitempty"`
	TPM2ToolsDir     string   `json:"tpm2_tools_dir,omitempty"`
	AKHandle         string   `json:"ak_handle,omitempty"`

	// SEVGuestDevice is the sev-guest device this host's sealing key is
	// derived through (`acp-bootstrap seal-keys`, ADR 0023; default
	// /dev/sev-guest). gcp-sev-snp, gcp-sev-snp-vtpm and aws-sev-snp only.
	SEVGuestDevice string `json:"sev_guest_device,omitempty"`
	// VTPMSealPCRs is the PCR selection the secret files are sealed to where
	// a vTPM seals them (ADR 0022; default PCRs 0 to 14, the boot the
	// operator pins): gcp-tdx, azure-cgpu, azure-sev-snp, gcp-sev-snp-vtpm,
	// and gcp-sev-snp under the sealer "both" or "tpm2".
	VTPMSealPCRs string `json:"vtpm_seal_pcrs,omitempty"`

	// VTPMQuotePCRs is the PCR selection the destination's vTPM quotes where
	// the quote carries the boot (ADR 0037): gcp-sev-snp-vtpm (default PCRs
	// 0 to 9), azure-sev-snp and azure-cgpu (default 0 to 14;
	// tee.TPMBootPCRsWithoutIMA leaves out IMA's PCR 10, so the pinned boot
	// holds across a restart). AKIntermediatesPath is a PEM file of the
	// certificates between a gcp-sev-snp-vtpm destination's attestation-key
	// certificate and Google's EK/AK root (default: the one the
	// certificate's issuer URL serves); gcp-sev-snp-vtpm only.
	VTPMQuotePCRs       string `json:"vtpm_quote_pcrs,omitempty"`
	AKIntermediatesPath string `json:"ak_intermediates_path,omitempty"`

	// AWSKMS is the KMS key a Nitro enclave's key files are sealed under,
	// and the vsock ports of the parent's forwarders to KMS and to the
	// instance metadata service (ADR 0036): the enclave has no network of
	// its own. aws-nitro only, and required there.
	AWSKMS *AWSKMSConfig `json:"aws_kms,omitempty"`

	// SecretFilesVsockPort is the parent's vsock port the enclave takes its
	// key files from at start (ADR 0036): they are sealed to the image's
	// PCR0, which the image itself makes, so they cannot be in it. Only the
	// paths this config names as key files are written, in the enclave's
	// memory. aws-nitro only, and required there.
	SecretFilesVsockPort uint32 `json:"secret_files_vsock_port,omitempty"`
}

// AWSKMSConfig names a Nitro enclave's KMS key and the parent's vsock
// ports that carry the enclave to KMS and to the instance metadata
// service.
type AWSKMSConfig struct {
	// KeyARN is the key the operator sealed the key files under.
	KeyARN string `json:"key_arn"`
	// Endpoint is KMS's host; empty means kms.<the key's Region>.amazonaws.com.
	Endpoint      string `json:"endpoint,omitempty"`
	KMSVsockPort  uint32 `json:"kms_vsock_port"`
	IMDSVsockPort uint32 `json:"imds_vsock_port"`
}

// sealerOptions is the configuration as the sealer's options; nil when
// the section is absent.
func (k *AWSKMSConfig) sealerOptions() *tee.AWSKMSSealerOptions {
	if k == nil {
		return nil
	}
	return &tee.AWSKMSSealerOptions{KeyARN: k.KeyARN, Endpoint: k.Endpoint, KMSVsockPort: k.KMSVsockPort, IMDSVsockPort: k.IMDSVsockPort}
}

// nitroHeartbeatPort is the parent's vsock port the enclave's init sends
// its boot heartbeat to; nitro-cli listens there, so no forwarder can.
const nitroHeartbeatPort = 9000

// DefaultSEVGuestDevice is where the Linux sev-guest driver appears.
const DefaultSEVGuestDevice = "/dev/sev-guest"

// SEVDevice is the sev-guest device to derive the sealing key through.
func (t TEEConfig) SEVDevice() string {
	if t.SEVGuestDevice != "" {
		return t.SEVGuestDevice
	}
	return DefaultSEVGuestDevice
}

// supportedProviders are the TEE backends this build can run.
var supportedProviders = []tee.Provider{tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM, tee.ProviderGCPTDX, tee.ProviderAzureCGPU, tee.ProviderAzureSEVSNP, tee.ProviderAWSSEVSNP, tee.ProviderAWSNitro, tee.ProviderSimulated, tee.ProviderAuto}

// SourceAuthorityConfig points at the source authority's public key file.
// The receiver verifies the signature of every handshake and token under
// it.
type SourceAuthorityConfig struct {
	// KeyID is the kid the source authority uses when signing.
	// Embedded in every CrossCloudHandshakeRequest and
	// KeyReleaseToken; the receiver looks up the pubkey by this
	// kid.
	KeyID string `json:"kid"`

	// PublicKeyPath holds the source authority's public key: a PEM-encoded
	// SubjectPublicKeyInfo, whose algorithm names its signature suite (ADR
	// 0031), or the raw 32 bytes of an Ed25519 key.
	PublicKeyPath string `json:"public_key_path"`
}

// CustodyConfig points at the operator's failover policy and the key it
// is verified under.
type CustodyConfig struct {
	// PolicyPath is the operator's signed failover policy, one that
	// names custodians (`vault-genome/failover-policy/v3`, as `acpctl
	// failover issue --custodian … --threshold K` writes it).
	PolicyPath string `json:"policy_path"`
	// OperatorKeyID and OperatorPublicKeyPath are the operator's key: the
	// policy is taken only under its signature.
	OperatorKeyID         string `json:"operator_kid"`
	OperatorPublicKeyPath string `json:"operator_public_key_path"`
	// CustodianVerifiers is the verifier registry file the reports of the
	// custodians' TEEs and of the machines of the policy's reserve are
	// verified with: the file their own crosscloud.verifier_registry_path
	// names, with an entry for each kind of TEE among them. A policy that
	// names a reserve has its set of custodians change without a new
	// policy, and this destination follows the set in force by the lineage
	// its copy of the outbox keeps, held to the policy as the sentinel holds
	// it (ADR 0042, decision 9): the file is required then.
	// InsecureSimulatedCustodians accepts machines whose TEE is simulated —
	// a key from a file signs their reports —, for tests only.
	CustodianVerifiers          string `json:"custodian_verifiers,omitempty"`
	InsecureSimulatedCustodians bool   `json:"insecure_simulated_custodians,omitempty"`
}

// Enabled reports whether the section is given at all.
func (c CustodyConfig) Enabled() bool {
	return c.PolicyPath != "" || c.OperatorKeyID != "" || c.OperatorPublicKeyPath != ""
}

// anchors is what verifies a report of each kind of TEE among the
// custodians and the machines of the reserve: the entry of that kind in
// the registry CustodianVerifiers names, read by the reader the custodians
// read it with. A simulated machine has no anchors and needs no entry:
// InsecureSimulatedCustodians alone accepts one.
func (c CustodyConfig) anchors() (func(tee.Provider) *tee.VerifierSpec, error) {
	var specs []tee.RegistrySpec
	if c.CustodianVerifiers != "" {
		var err error
		specs, err = tee.LoadRegistrySpecs(c.CustodianVerifiers, c.InsecureSimulatedCustodians)
		switch {
		case errors.Is(err, tee.ErrSimulatedEntry):
			return nil, fmt.Errorf("custody.custodian_verifiers: %w: accepted only with custody.insecure_simulated_custodians, for development and tests", err)
		case err != nil:
			return nil, fmt.Errorf("custody.custodian_verifiers: %w", err)
		}
	}
	entry := tee.Anchors(specs)
	return func(kind tee.Provider) *tee.VerifierSpec {
		if anchor := entry(kind); anchor != nil {
			return anchor
		}
		if kind == tee.ProviderSimulated && c.InsecureSimulatedCustodians {
			return &tee.VerifierSpec{Provider: kind}
		}
		return nil
	}, nil
}

// GenomeConfig points the restorer at its directories.
type GenomeConfig struct {
	// BundleDir holds sealed .genome bundles waiting for their keys.
	// A bundle is opaque without its key, so bundles can be replicated
	// here from anywhere, ahead of any release. Copy them in under
	// another name and rename them to *.genome, so the restorer never
	// reads a half-written bundle.
	BundleDir string `json:"bundle_dir"`

	// RestoreDir receives each restored genome at <restore_dir>/<key
	// id>/ and its signed receipt at <restore_dir>/<key id>.receipt.json.
	RestoreDir string `json:"restore_dir"`

	// RescanSeconds is how often to look again for the bundle of a key
	// that arrived first. Defaults to 5.
	RescanSeconds int `json:"rescan_seconds,omitempty"`

	// MaxBundleBytes bounds a bundle received over the API (POST
	// /v1/genome/bundles, ADR 0036) — the way into a destination with no
	// disk of its own, such as a Nitro enclave, where the bundle lives in
	// memory. Defaults to 1 GiB. A large bundle also needs
	// http.write_timeout_seconds long enough to receive it.
	MaxBundleBytes int64 `json:"max_bundle_bytes,omitempty"`

	// Gate, when set, proves each restored model works before the
	// receipt is signed: Command (the vg_genome door) recomputes the
	// genome's sealed fixtures here and the equivalence gate holds the
	// outputs to their references. The verdict goes into the receipt.
	Gate *GateConfig `json:"gate,omitempty"`

	// AfterRestore, when set, is the one command run after a restore whose
	// gate passed (ADR 0041): what goes on at this destination — training,
	// a sentinel, answers — is started by it. It needs gate.required.
	AfterRestore *AfterRestoreConfig `json:"after_restore,omitempty"`

	// Ring, when set, makes this destination a server of the fleet the
	// custody policy names (ADR 0044): it takes the move of the turn its
	// view of the ring shows, keeps copies of the ring's chains, and says
	// of itself to those the policy names. It needs custody, a policy that
	// names a fleet, gate.required, and no bundle_dir or after_restore.
	Ring *RingConfig `json:"ring,omitempty"`
}

// RingConfig is what a server of a fleet runs by.
type RingConfig struct {
	// Server is this server's index in the policy's fleet.
	Server uint32 `json:"server"`
	// SentinelKey is the seed of this server's sentinel key: its bare bytes,
	// or the file sealed to this host by `acp-bootstrap seal-keys` under
	// "genome.ring.sentinel_key". Its public key is the one the policy
	// names for Server.
	SentinelKey string `json:"sentinel_key"`
	// ChainsDir keeps the chains of the ring: this server's copies of the
	// others', each in <chains_dir>/<sentinel>-p<serial>-t<turn>.
	ChainsDir string `json:"chains_dir"`
	// Transport is how this server asks the other servers of the fleet.
	Transport RingTransportConfig `json:"transport"`
	// EverySeconds is how often it looks at the ring and takes copies.
	// Defaults to 2.
	EverySeconds int `json:"every_seconds,omitempty"`
	// ModelDir is the model's directory (ADR 0045, decision 1): what this
	// server's sentinel watches, where the operator's commands train and
	// answer. On the server the ring begins on it holds the model as
	// provisioned; a move puts there the genome restored. Beside it
	// <model_dir>.ring-next, <model_dir>.ring-try, <model_dir>.ring-was and
	// <model_dir>.ring-was-<n> are this server's own, and it removes what has
	// the name of a copy (.ring-next) or of a model before a move (.ring-was).
	ModelDir string `json:"model_dir"`
	// Train and Answer are the operator's commands the ring's hand runs once
	// the sentinel holds the custodians' words — the model's directory named
	// in them as the operator names it; one of them at the least.
	Train  *RingCommandConfig `json:"train,omitempty"`
	Answer *RingCommandConfig `json:"answer,omitempty"`
	// GraceSeconds is how long a command asked to stop is given before it is
	// killed, held at the start to the window the policy leaves between a
	// lease that ran out and the heartbeat timeout (handPause). When absent,
	// what that window leaves, thirty seconds at the most.
	GraceSeconds int `json:"grace_seconds,omitempty"`
	// Sentinel is how this server's sentinel watches the model.
	Sentinel RingSentinelConfig `json:"sentinel"`
}

// RingCommandConfig is a command of the operator's the ring's hand runs:
// its command line, and what it adds to the daemon's environment.
type RingCommandConfig struct {
	Command []string `json:"command"`
	// Env adds KEY=VALUE pairs to the command's environment.
	Env []string `json:"env,omitempty"`
}

// RingSentinelConfig is how a fleet server's sentinel watches the model:
// its pace, the CA the custodians' certificates are held to, its tripwires,
// and the arming record it stands on in the outbox of every turn.
type RingSentinelConfig struct {
	// IntervalSeconds is the time between its ticks: 3 when absent;
	// SettleSeconds how long the model stays unchanged before it is
	// sealed: 4; AskEverySeconds the time between its askings of one
	// custodian, each beside the others: 2. The operator's stop comes with a
	// custodian's answer.
	IntervalSeconds int `json:"interval_seconds,omitempty"`
	SettleSeconds   int `json:"settle_seconds,omitempty"`
	AskEverySeconds int `json:"ask_every_seconds,omitempty"`
	// CustodianCA is the CA bundle the custodians' certificates are held to
	// when the sentinel asks them for their words; the system's roots when
	// empty.
	CustodianCA string `json:"custodian_ca,omitempty"`
	// Tripwires are files nothing reads, and Probes commands that exit 0
	// while the machine is as it was armed (acpctl sentinel arm --tripwire,
	// --probe).
	Tripwires []string          `json:"tripwires,omitempty"`
	Probes    []RingProbeConfig `json:"probes,omitempty"`
	// Arming is the arming record this server's sentinel was armed with
	// (`acpctl sentinel arm`), which the policy names: the sentinel stands
	// on it in every turn's outbox. Required when the policy names this
	// server's arming; when empty, each turn's sentinel arms its tripwires
	// anew.
	Arming string `json:"arming,omitempty"`
}

// RingProbeConfig is a probe: its command line, and how long it may take
// (ten seconds when absent).
type RingProbeConfig struct {
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// Grace is the grace configured for a command of the ring's hand asked to
// stop, before it is killed: zero when none is, and the window the policy
// leaves gives it (handPause).
func (r RingConfig) Grace() time.Duration { return time.Duration(r.GraceSeconds) * time.Second }

// Interval, Settle and AskEvery are the sentinel's pace.
func (s RingSentinelConfig) Interval() time.Duration { return secondsOr(s.IntervalSeconds, 3) }
func (s RingSentinelConfig) Settle() time.Duration   { return secondsOr(s.SettleSeconds, 4) }
func (s RingSentinelConfig) AskEvery() time.Duration { return secondsOr(s.AskEverySeconds, 2) }

// Timeout is how long a probe may take.
func (p RingProbeConfig) Timeout() time.Duration { return secondsOr(p.TimeoutSeconds, 10) }

// secondsOr is n seconds, or otherwise seconds when n is not above 0.
func secondsOr(n, otherwise int) time.Duration {
	if n <= 0 {
		n = otherwise
	}
	return time.Duration(n) * time.Second
}

// RingTransportConfig is how a fleet server reaches the other servers of
// its fleet: with the fleet's bearer token — the one they hold their own
// API to, the custodians' too — and, to an https endpoint, a client
// certificate and the CA bundle their certificates are held to.
type RingTransportConfig struct {
	// BearerTokenFile is the fleet's token; empty: this daemon's own
	// (http.bearer_token, http.bearer_token_file).
	BearerTokenFile string `json:"bearer_token_file,omitempty"`
	// TLS is the client side of the fleet's mTLS.
	TLS RingTLSConfig `json:"tls"`
	// RequestTimeoutSeconds bounds a question to another server. Defaults
	// to 30.
	RequestTimeoutSeconds int `json:"request_timeout_seconds,omitempty"`
}

// RingTLSConfig is the client certificate a fleet server presents, its
// key — bare, or sealed to this host by `acp-bootstrap seal-keys` under
// "genome.ring.transport.tls.client_key" —, the CA bundle the other
// servers' certificates are held to, and the name they carry when it is
// not the endpoint's host.
type RingTLSConfig struct {
	Enabled    bool   `json:"enabled"`
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
	CABundle   string `json:"ca_bundle,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

// Every is how often a fleet server looks at its ring and takes copies.
func (r RingConfig) Every() time.Duration {
	if r.EverySeconds <= 0 {
		return 2 * time.Second
	}
	return time.Duration(r.EverySeconds) * time.Second
}

// RequestTimeout bounds a question to another server of the fleet.
func (t RingTransportConfig) RequestTimeout() time.Duration {
	if t.RequestTimeoutSeconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(t.RequestTimeoutSeconds) * time.Second
}

// AfterRestoreConfig configures the command a destination runs after a
// restore its gate passed.
type AfterRestoreConfig struct {
	// Command is run once for such a restore, after its receipt is signed;
	// in an argument "{genome}" is the restored genome's directory,
	// "{bundle}" the bundle it was restored from and "{generation}" its
	// generation. For example:
	// ["/usr/local/bin/go-on", "{genome}", "{bundle}", "{generation}"]
	Command []string `json:"command"`
	// Env adds KEY=VALUE pairs to the command's environment.
	Env []string `json:"env,omitempty"`
	// TimeoutSeconds bounds the command. Defaults to 60.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// GateConfig configures the restored-model gate.
type GateConfig struct {
	// Command runs the gate backend; "{genome}" in an argument is the
	// restored genome's directory. For example:
	// ["python3", "-m", "vg_genome", "door", "--genome", "{genome}",
	//  "--base", "/var/lib/acp/base/qwen2.5-0.5b", "--device", "cuda"]
	Command []string `json:"command"`
	// Env adds KEY=VALUE pairs to the backend's environment.
	Env []string `json:"env,omitempty"`
	// Atol and Rtol bound the float door: |a-e| <= atol + rtol*|e|.
	Atol float64 `json:"atol"`
	Rtol float64 `json:"rtol"`
	// MaxOutliers non-critical fixtures may miss; critical ones never.
	MaxOutliers int `json:"max_outliers,omitempty"`
	// TimeoutSeconds bounds a gate run. Defaults to 1800.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// Required fails a restore that cannot be gated rather than signing
	// for it without a verdict.
	Required bool `json:"required,omitempty"`
}

// Enabled reports whether genome restore is configured.
func (g GenomeConfig) Enabled() bool { return g.BundleDir != "" || g.RestoreDir != "" }

// HealthConfig controls /healthz and /readyz.
type HealthConfig struct {
	ListenAddress string `json:"listen_address"`
}

// LogConfig picks log verbosity and format.
type LogConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
	// VsockPort sends the log to the parent on this vsock port instead of
	// stderr: a production-mode Nitro enclave has no console anyone can
	// read (ADR 0036). aws-nitro only.
	VsockPort uint32 `json:"vsock_port,omitempty"`
}

// ReadHeaderTimeout returns HTTPConfig.ReadHeaderTimeoutSeconds as a
// Duration with a 5s default.
func (h HTTPConfig) ReadHeaderTimeout() time.Duration {
	if h.ReadHeaderTimeoutSeconds <= 0 {
		return 5 * time.Second
	}
	return time.Duration(h.ReadHeaderTimeoutSeconds) * time.Second
}

// WriteTimeout returns HTTPConfig.WriteTimeoutSeconds as a Duration
// with a 30s default.
func (h HTTPConfig) WriteTimeout() time.Duration {
	if h.WriteTimeoutSeconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(h.WriteTimeoutSeconds) * time.Second
}

// SealerMode is tee.sealer with the default applied.
func (t TEEConfig) SealerMode() tee.SealerMode {
	m, err := tee.ParseSealerMode(t.Sealer)
	if err != nil {
		return tee.SealerModeAuto
	}
	return m
}

// ResolveAuto replaces tee.provider "auto" with the family this host
// attests with (ADR 0025) and keeps where the answer came from in
// AutoResolvedFrom: what the kernel's configfs-tsm serves, or, under
// Azure's paravisor, what the vTPM's HCL report names. Any other provider
// is left as it is. It runs when the file is loaded, before validation,
// so that the family's own rules apply to the rest of the section.
func (t *TEEConfig) ResolveAuto() error {
	p, err := tee.ParseProvider(t.Provider)
	if err != nil || p != tee.ProviderAuto {
		return nil
	}
	family, name, err := tee.ResolveAuto(t.TSMReportDir)
	if err != nil {
		return fmt.Errorf("tee.provider=auto: %w", err)
	}
	t.Provider, t.AutoResolvedFrom = string(family), name
	return nil
}

// DefaultConfig returns the defaults a configuration file is read over.
func DefaultConfig() Config {
	return Config{
		HTTP: HTTPConfig{
			ListenAddress: "127.0.0.1:8443",
		},
		TEE: TEEConfig{
			WorkloadDescriptor: "acp-bootstrap-destination-v1",
		},
		Health: HealthConfig{
			ListenAddress: "127.0.0.1:8444",
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

// LoadConfigFile reads and decodes a JSON file on top of DefaultConfig,
// and resolves tee.provider "auto". A field it does not know is refused,
// so that a typo is caught at startup.
func LoadConfigFile(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("acp-bootstrap: open config %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	c, err := DecodeConfig(f)
	if err != nil {
		return Config{}, err
	}
	if err := c.TEE.ResolveAuto(); err != nil {
		return Config{}, fmt.Errorf("acp-bootstrap: %w", err)
	}
	return c, nil
}

// DecodeConfig decodes JSON from r into a Config on top of
// DefaultConfig. The two listen addresses have defaults for a host with
// a network; a file that names a vsock port, or the aws-nitro provider,
// is an enclave's, and a default the file did not write yields to it —
// an enclave has no address to listen on, not even loopback (ADR 0036).
// What the file wrote stands, and Validate judges it.
func DecodeConfig(r io.Reader) (Config, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return Config{}, fmt.Errorf("acp-bootstrap: read config: %w", err)
	}
	c := DefaultConfig()
	if err := safejson.Strict(raw, &c); err != nil {
		return Config{}, fmt.Errorf("acp-bootstrap: decode config: %w", err)
	}
	var written struct {
		HTTP struct {
			ListenAddress *string `json:"listen_address"`
		} `json:"http"`
		Health struct {
			ListenAddress *string `json:"listen_address"`
		} `json:"health"`
	}
	_ = json.Unmarshal(raw, &written) // the strict decode above already accepted raw
	if c.HTTP.ListenVsockPort != 0 && written.HTTP.ListenAddress == nil {
		c.HTTP.ListenAddress = ""
	}
	if p, err := tee.ParseProvider(c.TEE.Provider); err == nil && p == tee.ProviderAWSNitro && written.Health.ListenAddress == nil {
		c.Health.ListenAddress = ""
	}
	return c, nil
}

// ResolveSecrets loads the bearer token from the file the config names by
// path (http.bearer_token_file). Call it after Validate().
func (c *Config) ResolveSecrets() error {
	if c.HTTP.BearerTokenFile == "" {
		return nil
	}
	// The file may be sealed to this host (`acp-bootstrap seal-keys`, ADR 0023).
	raw, err := readSecret(c.TEE, c.HTTP.BearerTokenFile, 0, "http.bearer_token_file")
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return fmt.Errorf("acp-bootstrap: http.bearer_token_file %q is empty", c.HTTP.BearerTokenFile)
	}
	if (c.HTTP.ListenVsockPort != 0 || !exposure.IsLoopback(c.HTTP.ListenAddress)) && len(token) < exposure.MinBearerTokenLen {
		return fmt.Errorf("acp-bootstrap: token in %q too short for non-loopback listen_address %q (need >= %d characters)",
			c.HTTP.BearerTokenFile, c.HTTP.ListenAddress, exposure.MinBearerTokenLen)
	}
	c.HTTP.BearerToken = token
	return nil
}

// Validate enforces structural checks. Returns a joined error so
// operators see the full punch-list per run.
//
// Network exposure fails closed: plain HTTP and unauthenticated
// callers are accepted only on a loopback listen address. Beyond it
// the listener must speak TLS, and callers must present either a
// client certificate (http.tls.client_cas) or a bearer token of at
// least exposure.MinBearerTokenLen characters.
func (c Config) Validate() error {
	var errs []error

	if _, err := c.Crypto.Policy(); err != nil {
		errs = append(errs, fmt.Errorf("crypto: %w", err))
	}

	// exposed: the listener is reachable from outside this host — a
	// non-loopback address, or vsock (the parent instance's side).
	listenOK, exposed, where := false, false, fmt.Sprintf("listen_address %q", c.HTTP.ListenAddress)
	switch {
	case c.HTTP.ListenVsockPort != 0 && strings.TrimSpace(c.HTTP.ListenAddress) != "":
		errs = append(errs, errors.New("http: set only one of listen_address and listen_vsock_port"))
	case c.HTTP.ListenVsockPort == 0xFFFFFFFF:
		errs = append(errs, errors.New("http.listen_vsock_port 4294967295 is VMADDR_PORT_ANY, not a port"))
	case c.HTTP.ListenVsockPort != 0:
		listenOK, exposed, where = true, true, fmt.Sprintf("listen_vsock_port %d", c.HTTP.ListenVsockPort)
	case strings.TrimSpace(c.HTTP.ListenAddress) == "":
		errs = append(errs, errors.New("http.listen_address or http.listen_vsock_port required"))
	default:
		if _, _, err := net.SplitHostPort(c.HTTP.ListenAddress); err != nil {
			errs = append(errs, fmt.Errorf("http.listen_address invalid: %w", err))
		} else {
			listenOK, exposed = true, !exposure.IsLoopback(c.HTTP.ListenAddress)
		}
	}

	if c.HTTP.TLS.Enabled {
		if c.HTTP.TLS.ServerCert == "" {
			errs = append(errs, errors.New("http.tls.server_cert required when http.tls.enabled=true"))
		}
		if c.HTTP.TLS.ServerKey == "" {
			errs = append(errs, errors.New("http.tls.server_key required when http.tls.enabled=true"))
		}
	} else if c.HTTP.TLS.ClientCAs != "" {
		errs = append(errs, errors.New("http.tls.client_cas set but http.tls.enabled=false"))
	}
	if c.HTTP.BearerToken != "" && c.HTTP.BearerTokenFile != "" {
		errs = append(errs, errors.New("http: set only one of bearer_token and bearer_token_file"))
	}
	if listenOK && exposed {
		if !c.HTTP.TLS.Enabled {
			errs = append(errs, fmt.Errorf(
				"http.tls.enabled required: %s is not loopback (key-release traffic across a network must be encrypted)", where))
		}
		hasToken := c.HTTP.BearerToken != "" || c.HTTP.BearerTokenFile != ""
		if c.HTTP.TLS.ClientCAs == "" && !hasToken {
			errs = append(errs, fmt.Errorf(
				"http.tls.client_cas or http.bearer_token(_file) required: %s is not loopback", where))
		}
		if c.HTTP.BearerToken != "" && len(c.HTTP.BearerToken) < exposure.MinBearerTokenLen {
			errs = append(errs, fmt.Errorf(
				"http.bearer_token too short for non-loopback %s (need >= %d characters)", where, exposure.MinBearerTokenLen))
		}
	}

	if _, err := tee.ParseSealerMode(c.TEE.Sealer); err != nil {
		errs = append(errs, err)
	}
	switch provider, err := tee.ParseProvider(c.TEE.Provider); {
	case strings.TrimSpace(c.TEE.Provider) == "":
		errs = append(errs, errors.New("tee.provider required"))
	case err != nil:
		errs = append(errs, fmt.Errorf("tee.provider invalid: %w", err))
	case provider == tee.ProviderSimulated:
		if !c.TEE.InsecureSimulation {
			errs = append(errs, errors.New("tee.provider=simulated has no hardware isolation: set tee.insecure_simulation=true to run it, for development and tests only"))
		}
		if c.TEE.SeedPath == "" {
			errs = append(errs, errors.New("tee.seed_path required when tee.provider=simulated"))
		}
		if c.TEE.TSMReportDir != "" {
			errs = append(errs, errors.New("tee.tsm_report_dir applies to gcp-sev-snp and gcp-tdx only"))
		}
	case provider == tee.ProviderAuto:
		if c.TEE.SeedPath != "" || c.TEE.InsecureSimulation {
			errs = append(errs, errors.New("tee.seed_path and tee.insecure_simulation apply to the simulated provider only; tee.provider=auto runs the family configfs-tsm serves"))
		}
		if c.TEE.VTPMSealPCRs != "" {
			if err := tee.ValidatePCRSelection(c.TEE.VTPMSealPCRs); err != nil {
				errs = append(errs, fmt.Errorf("tee.vtpm_seal_pcrs: %w", err))
			}
		}
	case provider == tee.ProviderGCPSEVSNP || provider == tee.ProviderGCPTDX || provider == tee.ProviderGCPSEVSNPVTPM || provider == tee.ProviderAWSSEVSNP:
		if c.TEE.SeedPath != "" {
			errs = append(errs, errors.New("tee.seed_path applies to the simulated provider only; a hardware TEE signs with its own key"))
		}
		if c.TEE.InsecureSimulation {
			errs = append(errs, errors.New("tee.insecure_simulation applies to the simulated provider only"))
		}
		if provider == tee.ProviderAWSSEVSNP {
			if m := c.TEE.SealerMode(); m == tee.SealerModeBoth || m == tee.SealerModeTPM2 {
				errs = append(errs, errors.New("tee.sealer: an EC2 SEV-SNP instance has no vTPM in this build; aws-sev-snp seals with the firmware's derived key (tee.sealer auto or tee; ADR 0038)"))
			}
		}
	case provider == tee.ProviderAzureSEVSNP:
		if c.TEE.SeedPath != "" || c.TEE.InsecureSimulation {
			errs = append(errs, errors.New("tee.seed_path and tee.insecure_simulation apply to the simulated provider only"))
		}
		if c.TEE.TSMReportDir != "" {
			errs = append(errs, errors.New("tee.tsm_report_dir does not apply to azure-sev-snp (the report comes from the vTPM)"))
		}
		if len(c.TEE.GPUAttestCommand) > 0 {
			errs = append(errs, errors.New("tee.gpu_attest_command applies to azure-cgpu only (azure-sev-snp has no GPU)"))
		}
	case provider == tee.ProviderAzureCGPU:
		if c.TEE.SeedPath != "" || c.TEE.InsecureSimulation {
			errs = append(errs, errors.New("tee.seed_path and tee.insecure_simulation apply to the simulated provider only"))
		}
		if c.TEE.TSMReportDir != "" {
			errs = append(errs, errors.New("tee.tsm_report_dir does not apply to azure-cgpu (the report comes from the vTPM)"))
		}
		if len(c.TEE.GPUAttestCommand) == 0 {
			errs = append(errs, errors.New("tee.gpu_attest_command required when tee.provider=azure-cgpu (the command that obtains NVIDIA's attestation tokens for a nonce)"))
		}
	case provider == tee.ProviderAWSNitro:
		errs = append(errs, c.validateNitro()...)
	}
	if provider, err := tee.ParseProvider(c.TEE.Provider); err == nil && provider != tee.ProviderAWSNitro &&
		(c.TEE.AWSKMS != nil || c.TEE.SecretFilesVsockPort != 0 || c.Log.VsockPort != 0) {
		errs = append(errs, errors.New("tee.aws_kms, tee.secret_files_vsock_port and log.vsock_port apply to aws-nitro only"))
	}
	if lp, _ := tee.ParseProvider(c.TEE.Provider); lp != tee.ProviderAzureCGPU && lp != tee.ProviderAzureSEVSNP && (len(c.TEE.GPUAttestCommand) > 0 || c.TEE.AKHandle != "" ||
		(c.TEE.TPM2ToolsDir != "" && lp != tee.ProviderGCPSEVSNPVTPM)) {
		errs = append(errs, errors.New("tee.gpu_attest_command and ak_handle apply to azure-cgpu and azure-sev-snp only, and tpm2_tools_dir to those and gcp-sev-snp-vtpm"))
	}
	if lp, _ := tee.ParseProvider(c.TEE.Provider); lp != tee.ProviderGCPSEVSNPVTPM && c.TEE.AKIntermediatesPath != "" {
		errs = append(errs, errors.New("tee.ak_intermediates_path applies to gcp-sev-snp-vtpm only"))
	}
	if lp, _ := tee.ParseProvider(c.TEE.Provider); c.TEE.VTPMQuotePCRs != "" {
		if !tee.QuotesTheBoot(lp) && lp != tee.ProviderAuto {
			errs = append(errs, errors.New("tee.vtpm_quote_pcrs applies to gcp-sev-snp-vtpm, azure-sev-snp and azure-cgpu only, the families whose vTPM quotes the boot"))
		} else if err := tee.ValidatePCRSelection(c.TEE.VTPMQuotePCRs); err != nil {
			errs = append(errs, fmt.Errorf("tee.vtpm_quote_pcrs: %w", err))
		}
	}
	if strings.TrimSpace(c.TEE.WorkloadDescriptor) == "" {
		errs = append(errs, errors.New("tee.workload_descriptor required"))
	}

	if c.Custody.Enabled() {
		// The custodians of the policy are the sources; there is no one
		// authority to name beside them.
		if c.Custody.PolicyPath == "" || c.Custody.OperatorKeyID == "" || c.Custody.OperatorPublicKeyPath == "" {
			errs = append(errs, errors.New("custody: policy_path, operator_kid and operator_public_key_path required"))
		}
		if c.SourceAuthority.KeyID != "" || c.SourceAuthority.PublicKeyPath != "" {
			errs = append(errs, errors.New("custody and source_authority are both given: a destination takes keys from one authority, or shares from the custodians of the policy, not both"))
		}
		if !c.Genome.Enabled() {
			errs = append(errs, errors.New("custody needs genome: a destination under custody restores, and tells the custodians which generation it holds whole"))
		}
	} else if c.Genome.Ring != nil {
		errs = append(errs, errors.New("genome.ring needs custody: a server of a fleet takes the shares of the custodians its policy names"))
	} else {
		if c.SourceAuthority.KeyID == "" {
			errs = append(errs, errors.New("source_authority.kid required"))
		}
		if c.SourceAuthority.PublicKeyPath == "" {
			errs = append(errs, errors.New("source_authority.public_key_path required"))
		}
	}

	if c.Genome.Enabled() {
		errs = append(errs, c.Genome.validate()...)
	}

	if c.Health.ListenAddress != "" {
		if _, _, err := net.SplitHostPort(c.Health.ListenAddress); err != nil {
			errs = append(errs, fmt.Errorf("health.listen_address invalid: %w", err))
		}
	}

	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q invalid (want debug|info|warn|error)", c.Log.Level))
	}
	switch strings.ToLower(c.Log.Format) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q invalid (want json|text)", c.Log.Format))
	}

	if provider, err := tee.ParseProvider(c.TEE.Provider); err == nil {
		if c.TEE.SEVGuestDevice != "" && provider != tee.ProviderGCPSEVSNP && provider != tee.ProviderGCPSEVSNPVTPM && provider != tee.ProviderAWSSEVSNP {
			errs = append(errs, errors.New("tee.sev_guest_device applies to gcp-sev-snp, gcp-sev-snp-vtpm and aws-sev-snp only"))
		}
		if c.TEE.VTPMSealPCRs != "" {
			switch {
			case provider == tee.ProviderGCPTDX || provider == tee.ProviderAzureCGPU || provider == tee.ProviderAzureSEVSNP || provider == tee.ProviderGCPSEVSNPVTPM,
				provider == tee.ProviderGCPSEVSNP && (c.TEE.SealerMode() == tee.SealerModeBoth || c.TEE.SealerMode() == tee.SealerModeTPM2):
				if err := tee.ValidatePCRSelection(c.TEE.VTPMSealPCRs); err != nil {
					errs = append(errs, fmt.Errorf("tee.vtpm_seal_pcrs: %w", err))
				}
			default:
				errs = append(errs, errors.New("tee.vtpm_seal_pcrs applies where a vTPM seals: gcp-tdx, azure-cgpu, azure-sev-snp, gcp-sev-snp-vtpm, and gcp-sev-snp under tee.sealer both or tpm2"))
			}
		}
	}
	return errors.Join(errs...)
}

// validateNitro holds a Nitro enclave's configuration to what an enclave
// is (ADR 0036): no network but vsock, so the API listens on a vsock port
// and there is no health listener; the key files come from the parent and
// open only through KMS, released to the enclave's attestation; the
// parent's vsock ports it dials are distinct, and none is nitro-cli's
// boot heartbeat.
func (c Config) validateNitro() []error {
	var errs []error
	if c.TEE.SeedPath != "" || c.TEE.InsecureSimulation {
		errs = append(errs, errors.New("tee.seed_path and tee.insecure_simulation apply to the simulated provider only"))
	}
	if c.TEE.TSMReportDir != "" {
		errs = append(errs, errors.New("tee.tsm_report_dir does not apply to aws-nitro (the document comes from the NSM)"))
	}
	if _, err := tee.SealerKindForProvider(tee.ProviderAWSNitro, c.TEE.SealerMode()); err != nil {
		errs = append(errs, err)
	}
	if c.HTTP.ListenVsockPort == 0 {
		errs = append(errs, errors.New("tee.provider=aws-nitro: http.listen_vsock_port required (an enclave has no network interface; its parent forwards to the port)"))
	}
	if strings.TrimSpace(c.Health.ListenAddress) != "" {
		errs = append(errs, errors.New(`tee.provider=aws-nitro: health.listen_address must be "" (an enclave has no network interface, not even loopback)`))
	}
	if c.TEE.SecretFilesVsockPort == 0 {
		errs = append(errs, errors.New("tee.provider=aws-nitro: tee.secret_files_vsock_port required (the key files are sealed to the image, so they come from the parent, not in the image)"))
	}
	k := c.TEE.AWSKMS
	if k == nil {
		errs = append(errs, errors.New("tee.provider=aws-nitro: tee.aws_kms required (the key the files are sealed under, and the parent's vsock ports to KMS and the instance metadata service)"))
	} else {
		if _, err := tee.ParseAWSKMSKeyARN(k.KeyARN); err != nil {
			errs = append(errs, fmt.Errorf("tee.aws_kms.key_arn: %w", err))
		}
		if k.KMSVsockPort == 0 || k.IMDSVsockPort == 0 {
			errs = append(errs, errors.New("tee.aws_kms.kms_vsock_port and tee.aws_kms.imds_vsock_port required"))
		}
	}
	dialed := map[string]uint32{"tee.secret_files_vsock_port": c.TEE.SecretFilesVsockPort, "log.vsock_port": c.Log.VsockPort}
	if k != nil {
		dialed["tee.aws_kms.kms_vsock_port"], dialed["tee.aws_kms.imds_vsock_port"] = k.KMSVsockPort, k.IMDSVsockPort
	}
	names := make([]string, 0, len(dialed))
	for name := range dialed {
		names = append(names, name)
	}
	slices.Sort(names)
	seen := map[uint32]string{}
	for _, name := range names {
		port := dialed[name]
		switch {
		case port == 0:
		case port == nitroHeartbeatPort:
			errs = append(errs, fmt.Errorf("%s %d is the parent's port nitro-cli receives the enclave's boot heartbeat on; a forwarder cannot listen there", name, port))
		case port == 0xFFFFFFFF:
			errs = append(errs, fmt.Errorf("%s 4294967295 is VMADDR_PORT_ANY, not a port", name))
		case seen[port] != "":
			errs = append(errs, fmt.Errorf("%s and %s are the same vsock port %d; each forwarder on the parent has its own", seen[port], name, port))
		default:
			seen[port] = name
		}
	}
	return errs
}

func (g GenomeConfig) validate() []error {
	var errs []error
	dirs := map[string]string{"genome.bundle_dir": g.BundleDir, "genome.restore_dir": g.RestoreDir}
	if g.Ring != nil {
		// A fleet server keeps the copies of the ring's chains, each in a
		// directory of its own, and restores each turn's move apart.
		dirs = map[string]string{"genome.ring.chains_dir": g.Ring.ChainsDir, "genome.ring.model_dir": g.Ring.ModelDir, "genome.restore_dir": g.RestoreDir}
		errs = append(errs, g.Ring.validate(g)...)
	}
	for name, dir := range dirs {
		if dir == "" {
			errs = append(errs, fmt.Errorf("%s required when genome restore is configured", name))
		} else if !filepath.IsAbs(dir) {
			errs = append(errs, fmt.Errorf("%s %q must be an absolute path", name, dir))
		}
	}
	if g.BundleDir != "" && g.RestoreDir != "" && apart(g.BundleDir, g.RestoreDir) != nil {
		errs = append(errs, errors.New("genome.bundle_dir and genome.restore_dir must be separate directories, neither inside the other"))
	}
	if g.RescanSeconds < 0 {
		errs = append(errs, errors.New("genome.rescan_seconds must not be negative"))
	}
	if g.MaxBundleBytes < 0 {
		errs = append(errs, errors.New("genome.max_bundle_bytes must not be negative"))
	}
	if gate := g.Gate; gate != nil {
		if len(gate.Command) == 0 || strings.TrimSpace(gate.Command[0]) == "" {
			errs = append(errs, errors.New("genome.gate.command required"))
		}
		if gate.Atol < 0 || gate.Rtol < 0 || gate.MaxOutliers < 0 || gate.TimeoutSeconds < 0 {
			errs = append(errs, errors.New("genome.gate: atol, rtol, max_outliers and timeout_seconds must not be negative"))
		}
		for _, kv := range gate.Env {
			if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
				errs = append(errs, fmt.Errorf("genome.gate.env %q is not KEY=VALUE", kv))
			}
		}
	}
	if after := g.AfterRestore; after != nil {
		if len(after.Command) == 0 || strings.TrimSpace(after.Command[0]) == "" {
			errs = append(errs, errors.New("genome.after_restore.command required"))
		}
		if after.TimeoutSeconds < 0 {
			errs = append(errs, errors.New("genome.after_restore.timeout_seconds must not be negative"))
		}
		for _, kv := range after.Env {
			if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
				errs = append(errs, fmt.Errorf("genome.after_restore.env %q is not KEY=VALUE", kv))
			}
		}
		if g.Gate == nil || !g.Gate.Required {
			errs = append(errs, errors.New("genome.after_restore needs genome.gate with required set: nothing starts on a model that was not proven here"))
		}
	}
	return errs
}

// apart says whether two directories are separate, neither inside the
// other.
func apart(a, b string) error {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if a == b || strings.HasPrefix(b+string(filepath.Separator), a+string(filepath.Separator)) || strings.HasPrefix(a+string(filepath.Separator), b+string(filepath.Separator)) {
		return fmt.Errorf("%s and %s are not separate directories", a, b)
	}
	return nil
}

// validate holds a fleet server's section to what it needs, beside the
// genome section it is part of.
func (r RingConfig) validate(g GenomeConfig) []error {
	var errs []error
	if r.Server < 1 {
		errs = append(errs, errors.New("genome.ring.server: this server's index in the policy's fleet, from 1, required"))
	}
	if r.SentinelKey == "" {
		errs = append(errs, errors.New("genome.ring.sentinel_key required: a fleet server signs what it says of itself under its sentinel's key"))
	}
	if r.ChainsDir != "" && g.RestoreDir != "" && apart(r.ChainsDir, g.RestoreDir) != nil {
		errs = append(errs, errors.New("genome.ring.chains_dir and genome.restore_dir must be separate directories, neither inside the other"))
	}
	if g.BundleDir != "" {
		errs = append(errs, errors.New("genome.bundle_dir is a destination's of one standby: a fleet server keeps the copies of the ring's chains in genome.ring.chains_dir"))
	}
	if g.AfterRestore != nil {
		errs = append(errs, errors.New("genome.after_restore is a destination's of one standby: on a fleet server the ring's hand takes its place (ADR 0045, decision 1)"))
	}
	if g.Gate == nil || !g.Gate.Required {
		errs = append(errs, errors.New("genome.ring needs genome.gate with required set: a fleet server goes on only on a model proven here"))
	}
	if r.EverySeconds < 0 || r.Transport.RequestTimeoutSeconds < 0 {
		errs = append(errs, errors.New("genome.ring: every_seconds and transport.request_timeout_seconds must not be negative"))
	}
	if t := r.Transport.TLS; t.Enabled && (t.ClientCert == "" || t.ClientKey == "" || t.CABundle == "") {
		errs = append(errs, errors.New("genome.ring.transport.tls: client_cert, client_key and ca_bundle required when enabled"))
	}
	// The ring's hand (ADR 0045, decision 1).
	for name, dir := range map[string]string{"genome.ring.chains_dir": r.ChainsDir, "genome.restore_dir": g.RestoreDir} {
		if r.ModelDir != "" && dir != "" && apart(r.ModelDir, dir) != nil {
			errs = append(errs, fmt.Errorf("genome.ring.model_dir and %s must be separate directories, neither inside the other", name))
		}
	}
	if r.Train == nil && r.Answer == nil {
		errs = append(errs, errors.New("genome.ring: train, answer or both required: the model the ring's hand runs (ADR 0045, decision 1)"))
	}
	for name, c := range map[string]*RingCommandConfig{"train": r.Train, "answer": r.Answer} {
		if c == nil {
			continue
		}
		if len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
			errs = append(errs, fmt.Errorf("genome.ring.%s.command required", name))
		}
		for _, kv := range c.Env {
			if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
				errs = append(errs, fmt.Errorf("genome.ring.%s.env %q is not KEY=VALUE", name, kv))
			}
		}
	}
	sc := r.Sentinel
	if r.GraceSeconds < 0 || sc.IntervalSeconds < 0 || sc.SettleSeconds < 0 || sc.AskEverySeconds < 0 {
		errs = append(errs, errors.New("genome.ring: grace_seconds and the sentinel's interval, settle and ask_every seconds must not be negative"))
	}
	for _, w := range sc.Tripwires {
		if !filepath.IsAbs(w) {
			errs = append(errs, fmt.Errorf("genome.ring.sentinel.tripwires: %q must be an absolute path", w))
		}
	}
	for i, pr := range sc.Probes {
		if len(pr.Command) == 0 || strings.TrimSpace(pr.Command[0]) == "" || pr.TimeoutSeconds < 0 {
			errs = append(errs, fmt.Errorf("genome.ring.sentinel.probes[%d]: a command, and a timeout that is not negative", i))
		}
	}
	return errs
}
