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

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// destinationIdentity is what a source operator needs in order to trust
// this destination: its TEE family and measurement (for the allow-list
// and the verifier registry) and, for the simulated backend, the key its
// Evidence is signed with. Hardware Evidence is signed by the vendor's
// certificate chain instead, so no attestor key is printed for it.
type destinationIdentity struct {
	TEEProvider    string `json:"tee_provider"`
	MeasurementHex string `json:"measurement_hex"`
	// Sealer is how this host seals its secret files (tee.sealer, ADR 0025).
	Sealer               string `json:"sealer,omitempty"`
	AttestorPublicKeyPEM string `json:"attestor_public_key_pem,omitempty"`
	// InsecureSimulation is true for a destination with no hardware
	// isolation, so a source operator pinning it sees that it is one.
	InsecureSimulation bool `json:"insecure_simulation,omitempty"`
	// TDX is what a gcp-tdx measurement is made of.
	TDX *tdxIdentity `json:"tdx,omitempty"`
	// VTPM is what the guest's vTPM measured of its boot, for the families
	// that quote one.
	VTPM *vtpmIdentity `json:"vtpm,omitempty"`
	// CryptoProfile and KEMSuites are the cryptographic profile (ADR
	// 0029): the suites this destination generates a handshake key under,
	// in its order of preference.
	CryptoProfile string   `json:"crypto_profile"`
	KEMSuites     []string `json:"kem_suites"`
	// SignatureSuites are the suites this destination accepts the source
	// authority's signatures under (ADR 0031).
	SignatureSuites []string `json:"signature_suites"`
	// FIPS140 is the cryptographic module this process runs on (ADR 0030).
	FIPS140 crypto.FIPS140 `json:"fips140"`
}

// fleetServerIdentity is what `acp-bootstrap identity -fleet` prints on a
// server of a fleet: the form `acpctl failover issue --fleet-server
// identity=` reads — the server's TEE and what it attests, for a simulated
// one the key its reports are signed with, and its sentinel's key — and,
// beside it, what the server's family pins the machine by: the CHIP_ID its
// reports name, or on EC2 the provider whose VLEK signs them (ADR 0044,
// decision 1). It is printed from the server's own configuration — the
// producer it runs and the sentinel key genome.ring names, bare or sealed
// to this host —, so that the policy pins what the server runs.
type fleetServerIdentity struct {
	TEE                    string `json:"tee"`
	MeasurementHex         string `json:"measurement_hex"`
	AttestorPublicKeyPEM   string `json:"attestor_public_key_pem,omitempty"`
	SentinelKeyID          string `json:"sentinel"`
	SentinelPublicKeyPEM   string `json:"sentinel_public_key_pem"`
	SentinelSignatureSuite string `json:"sentinel_signature_suite"`
	ChipIDHex              string `json:"chip_id_hex,omitempty"`
	CSPID                  string `json:"csp_id,omitempty"`
}

// runIdentity implements `acp-bootstrap identity -config <path>`: it
// builds the configured TEE producer and prints the destination's
// identity as JSON, without opening any listener; with -fleet, the
// identity of a server of a fleet instead (fleetServerIdentity), its
// sentinel's key under -signature-suite.
func runIdentity(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("acp-bootstrap identity", flag.ContinueOnError)
	var configPath, suiteName string
	var fleet bool
	fs.StringVar(&configPath, "config", "", "path to JSON config file (required)")
	fs.BoolVar(&fleet, "fleet", false, "print what the operator pins this server of a fleet by (acpctl failover issue --fleet-server identity=)")
	fs.StringVar(&suiteName, "signature-suite", string(crypto.SuiteEd25519), "with -fleet: the suite of the sentinel's key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("acp-bootstrap identity: -config is required")
	}
	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("acp-bootstrap identity: config validation: %w", err)
	}
	producer, err := buildTEEProducer(cfg.TEE)
	if err != nil {
		return err
	}
	if fleet {
		return printFleetServerIdentity(cfg, producer, suiteName, w)
	}
	suites, err := cfg.Crypto.Policy()
	if err != nil {
		return fmt.Errorf("acp-bootstrap identity: crypto: %w", err)
	}
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return fmt.Errorf("acp-bootstrap identity: crypto: %w", err)
	}
	id := destinationIdentity{
		TEEProvider:     cfg.TEE.Provider,
		MeasurementHex:  hex.EncodeToString(producer.Measurement()),
		CryptoProfile:   string(suites.Profile()),
		FIPS140:         crypto.FIPSStatus(),
		KEMSuites:       suites.SuiteIDs(),
		SignatureSuites: sigPol.AcceptIDs(),
	}
	if kind, err := tee.SealerKindFor(producer, cfg.TEE.SealerMode()); err == nil {
		id.Sealer = string(kind)
	}
	if sim, ok := producer.(*tee.Simulated); ok {
		pemBytes, err := crypto.PublicKeyPEM(sim.PublicKey())
		if err != nil {
			return err
		}
		id.AttestorPublicKeyPEM = string(pemBytes)
		id.InsecureSimulation = true
	}
	id.TDX = tdxIdentityOf(producer)
	id.VTPM = vtpmIdentityOf(producer)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(id)
}

// printFleetServerIdentity prints this server of a fleet's identity
// (fleetServerIdentity): its sentinel's key under the suite named, the
// chip or the provider its producer's reports name.
func printFleetServerIdentity(cfg Config, producer tee.Producer, suiteName string, w io.Writer) error {
	if cfg.Genome.Ring == nil {
		return errors.New("acp-bootstrap identity -fleet: the configuration names no genome.ring: this host is no server of a fleet")
	}
	// The family by the name the daemon runs it under, whatever spelling
	// the configuration gave (ADR 0025): the name a fleet entry pins.
	kind, err := tee.ParseProvider(cfg.TEE.Provider)
	if err != nil {
		return fmt.Errorf("acp-bootstrap identity -fleet: tee.provider: %w", err)
	}
	suite, err := crypto.SuiteOrDefault(suiteName)
	if err == nil {
		err = suite.Available()
	}
	if err != nil {
		return fmt.Errorf("acp-bootstrap identity -fleet: -signature-suite %q: %w", suiteName, err)
	}
	key, err := ringSentinelKeyOf(cfg, suite)
	if err != nil {
		return err
	}
	pub := key.Public()
	key.Zeroize()
	pubPEM, err := pub.PEM()
	if err != nil {
		return err
	}
	id := fleetServerIdentity{TEE: string(kind), MeasurementHex: hex.EncodeToString(producer.Measurement()),
		SentinelKeyID: sentinel.KeyID(pub), SentinelPublicKeyPEM: string(pubPEM), SentinelSignatureSuite: string(pub.Suite)}
	if sim, ok := producer.(*tee.Simulated); ok {
		pemBytes, err := crypto.PublicKeyPEM(sim.PublicKey())
		if err != nil {
			return err
		}
		id.AttestorPublicKeyPEM = string(pemBytes)
	}
	if chip, ok := tee.ChipOf(producer); ok {
		id.ChipIDHex = chip
	}
	if vlek, ok := tee.VLEKOf(producer); ok {
		id.CSPID = vlek.CSPID
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(id)
}

// tdxIdentity is what a TDX guest's measurement is made of: MRTD and the
// four RTMRs, hashed together (SHA-384) into the measurement above.
type tdxIdentity struct {
	MRTDHex string   `json:"mrtd_hex"`
	RTMRHex []string `json:"rtmr_hex"`
}

func tdxIdentityOf(p tee.Producer) *tdxIdentity {
	t, ok := p.(*tee.GCPTDXProducer)
	if !ok {
		return nil
	}
	mrtd := t.MRTD()
	rtmr := t.RTMRs()
	out := &tdxIdentity{MRTDHex: hex.EncodeToString(mrtd[:])}
	for i := range rtmr {
		out.RTMRHex = append(out.RTMRHex, hex.EncodeToString(rtmr[i][:]))
	}
	return out
}

// vtpmIdentity is what a guest's vTPM (azure-cgpu, azure-sev-snp,
// gcp-sev-snp-vtpm) measured of its boot: the PCRs quoted and their
// digest, which a peer pins (pcr_digests).
type vtpmIdentity struct {
	PCRs         []string `json:"pcrs"`
	PCRDigestHex string   `json:"pcr_digest_hex"`
}

func vtpmIdentityOf(p tee.Producer) *vtpmIdentity {
	pcrs, digest, ok := tee.VTPMBootOf(p)
	if !ok {
		return nil
	}
	return &vtpmIdentity{PCRs: pcrs, PCRDigestHex: hex.EncodeToString(digest)}
}
