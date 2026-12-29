// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/shared/awskms"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// operatorKMS builds the KMS client an operator seals a Nitro enclave's
// key files with; a variable so the tests stand in for KMS.
var operatorKMS = func(region, endpoint string, creds awskms.Credentials) (*awskms.Client, error) {
	return awskms.New(awskms.Config{Region: region, Endpoint: endpoint, Credentials: creds})
}

type sealKeysOutput struct {
	TEE            string        `json:"tee"`
	Sealer         string        `json:"sealer"`
	MeasurementHex string        `json:"measurement_hex"`
	Sealed         []tee.KeyFile `json:"sealed"`
	AlreadySealed  []tee.KeyFile `json:"already_sealed,omitempty"`
}

// secretFiles are the secret files the config names: the TLS server key
// when TLS is on, the bearer token file when one is set, and on a server
// of a fleet its sentinel key and what it reaches the other servers with.
// Each is sealed under its config name, so a file sealed as one does not
// open as another.
func secretFiles(cfg Config) []tee.KeyFile {
	var files []tee.KeyFile
	if cfg.HTTP.TLS.Enabled && cfg.HTTP.TLS.ServerKey != "" {
		files = append(files, tee.KeyFile{Name: "http.tls.server_key", Path: cfg.HTTP.TLS.ServerKey})
	}
	if cfg.HTTP.BearerTokenFile != "" {
		files = append(files, tee.KeyFile{Name: "http.bearer_token_file", Path: cfg.HTTP.BearerTokenFile})
	}
	if r := cfg.Genome.Ring; r != nil {
		files = append(files, tee.KeyFile{Name: "genome.ring.sentinel_key", Path: r.SentinelKey})
		if r.Transport.TLS.Enabled && r.Transport.TLS.ClientKey != "" {
			files = append(files, tee.KeyFile{Name: "genome.ring.transport.tls.client_key", Path: r.Transport.TLS.ClientKey})
		}
		if r.Transport.BearerTokenFile != "" {
			files = append(files, tee.KeyFile{Name: "genome.ring.transport.bearer_token_file", Path: r.Transport.BearerTokenFile})
		}
	}
	return files
}

// runSealKeys implements `acp-bootstrap seal-keys -config <path>`: the secret
// files the config names are sealed to this host's TEE where they lie (ADR
// 0023, tee.SealKeyFiles). Run it once the config is final and before the
// daemon's first start; a new chip, image or boot of a vTPM host needs new
// files.
//
// A Nitro enclave's files are sealed outside it, for its image (ADR 0036):
// `seal-keys -config <path> -pcr0 <hex> [-root <dir>]` under the
// operator's AWS credentials, the files read at the config's paths under
// -root (the enclave's files, staged on this machine) and sealed there;
// the parent hands them to the enclave, where KMS opens them for that
// image's attestation only.
func runSealKeys(args []string, stdout, stderr io.Writer, creds awskms.StaticCredentials) error {
	fs := flag.NewFlagSet("acp-bootstrap seal-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, pcr0Hex, root string
	fs.StringVar(&configPath, "config", "", "path to JSON config file (required)")
	fs.StringVar(&pcr0Hex, "pcr0", "", "aws-nitro: the image's PCR0, `hex`, as nitro-cli describe-eif prints it; the files are sealed for that image, outside the enclave")
	fs.StringVar(&root, "root", "", "aws-nitro: the directory the config's key-file paths are read under on this machine (the enclave's files, staged)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("acp-bootstrap seal-keys: -config is required")
	}
	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: config validation: %w", err)
	}
	if provider, _ := tee.ParseProvider(cfg.TEE.Provider); provider == tee.ProviderAWSNitro || pcr0Hex != "" || root != "" {
		return sealNitroKeys(cfg, pcr0Hex, root, stdout, stderr, creds)
	}
	producer, err := buildTEEProducer(cfg.TEE)
	if err != nil {
		return err
	}
	sealer, closer, provider, kind, err := hostSealer(cfg.TEE)
	if err != nil {
		return err
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}
	if kind == tee.SealerKindSimulated {
		fmt.Fprintln(stderr, "acp-bootstrap seal-keys: SIMULATED TEE: the files are sealed under a key derived from the simulated measurement, with no hardware behind it; development and tests only")
	}
	measurement := producer.Measurement()
	out := sealKeysOutput{TEE: string(provider), MeasurementHex: hex.EncodeToString(measurement), Sealer: string(kind)}
	out.Sealed, out.AlreadySealed, err = tee.SealKeyFiles(secretFiles(cfg), "", tee.SealOfHost(sealer, kind, provider, measurement), durable.Replace)
	if err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: %w", err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// sealNitroKeys seals a Nitro enclave's key files outside it, for the
// image whose PCR0 is given (ADR 0036): a data key from KMS's
// GenerateDataKey under the encryption context naming that PCR0 and the
// file, the file sealed under it. The files cannot be opened here — only
// the enclave can, through KMS, released to its attestation — so a file
// already sealed is kept when it names this image and its own name, and
// refused otherwise.
func sealNitroKeys(cfg Config, pcr0Hex, root string, stdout, stderr io.Writer, creds awskms.StaticCredentials) error {
	if provider, _ := tee.ParseProvider(cfg.TEE.Provider); provider != tee.ProviderAWSNitro {
		return fmt.Errorf("acp-bootstrap seal-keys: -pcr0 and -root seal a Nitro enclave's key files; this config's tee.provider is %s", cfg.TEE.Provider)
	}
	if pcr0Hex == "" {
		return errors.New("acp-bootstrap seal-keys: on aws-nitro the key files are sealed outside the enclave, for its image: -pcr0 <the image's PCR0, from nitro-cli describe-eif>")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(pcr0Hex))
	if err != nil || len(raw) != 48 {
		return errors.New("acp-bootstrap seal-keys: -pcr0 is the image's PCR0: a SHA-384, 96 hex characters")
	}
	measurement := tee.Measurement(raw)
	if measurement.IsZero() {
		return errors.New("acp-bootstrap seal-keys: -pcr0 is zero, a debug-mode enclave's; key files are sealed to a production-mode image only")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return errors.New("acp-bootstrap seal-keys: sealing for a Nitro image asks KMS for a data key under the operator's AWS credentials: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN for a role's)")
	}
	region, err := tee.ParseAWSKMSKeyARN(cfg.TEE.AWSKMS.KeyARN)
	if err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: tee.aws_kms.key_arn: %w", err)
	}
	client, err := operatorKMS(region, cfg.TEE.AWSKMS.Endpoint, creds)
	if err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: %w", err)
	}
	sealer, err := tee.NewAWSNitroSealer(tee.AWSNitroSealerConfig{KeyARN: cfg.TEE.AWSKMS.KeyARN, Measurement: measurement, KMS: client})
	if err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: %w", err)
	}
	pcr0 := hex.EncodeToString(measurement)
	out := sealKeysOutput{TEE: string(tee.ProviderAWSNitro), MeasurementHex: pcr0, Sealer: string(tee.SealerKindAWSKMSAttested)}
	out.Sealed, out.AlreadySealed, err = tee.SealKeyFiles(secretFiles(cfg), root, tee.KeyFileSeal{
		Seal: func(plain []byte, name string) ([]byte, error) {
			return tee.SealSecretWith(plain, sealer, tee.SealerKindAWSKMSAttested, tee.ProviderAWSNitro, measurement, name)
		},
		// The enclave alone can open them: they are held to it by what they name.
		Holds: func(raw []byte, name string) error {
			s, err := tee.ParseSealedSecret(raw)
			if err != nil {
				return err
			}
			if s.TEE != string(tee.ProviderAWSNitro) || s.Sealer != string(tee.SealerKindAWSKMSAttested) || s.MeasurementHex != pcr0 || s.Name != name {
				return fmt.Errorf("it is of %s for %s… as %q; give the bare file to seal it for this image", s.TEE, s.MeasurementHex[:min(16, len(s.MeasurementHex))], s.Name)
			}
			return nil
		},
	}, durable.Replace)
	if err != nil {
		return fmt.Errorf("acp-bootstrap seal-keys: %w", err)
	}
	fmt.Fprintf(stderr, "acp-bootstrap seal-keys: sealed for the image whose PCR0 is %s…: the files open only in its enclave, through KMS, released to its attestation\n", pcr0[:16])
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
