// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// sentinelCustodyFlags are the flags of `sentinel watch` for a sentinel
// that deals to custodians (ADR 0042, decisions 4 and 9). The custodians
// are the operator's to name: the sentinel is given the signed policy and
// the operator's public key, deals each share to the key its custodian
// named in a word, and asks the custodians for their words at the
// endpoints the policy gives.
type sentinelCustodyFlags struct {
	policy, operatorPub, operatorKID      *string
	amdCertChain, amdKDSURL, vcekCacheDir *string
	ca                                    *string
	insecureSimulated                     *bool
	askEvery                              *time.Duration
}

func addSentinelCustodyFlags(fs *flag.FlagSet) *sentinelCustodyFlags {
	return &sentinelCustodyFlags{
		policy:            fs.String("policy", "", "The operator's signed failover policy that names the custodians (ADR 0042): every genome key is split into shares, one for each custodian (this, or --escrow-to, is required)"),
		operatorPub:       fs.String("operator-pub", "", "With --policy: the operator's public key the policy is verified under: PEM, or 32 raw bytes (Ed25519)"),
		operatorKID:       fs.String("operator-kid", "", "With --policy: the operator key ID the policy must name as its signer"),
		amdCertChain:      fs.String("custodian-amd-cert-chain", "", "With --policy: the AMD ASK+ARK chain (PEM) that verifies the reports of gcp-sev-snp custodians"),
		amdKDSURL:         fs.String("custodian-amd-kds-url", "", "With --policy: a mirror of AMD KDS to fetch the custodians' VCEK from (default: AMD's)"),
		vcekCacheDir:      fs.String("custodian-vcek-cache-dir", "", "With --policy: where the custodians' VCEK certificates are kept between runs"),
		ca:                fs.String("custodian-ca", "", "With --policy: the CA bundle (PEM) the custodians' endpoints are verified under (default: the system's)"),
		insecureSimulated: fs.Bool("insecure-simulated-custodians", false, "With --policy: accept custodians whose TEE is simulated (a key from a file signs their reports); tests only"),
		askEvery:          fs.Duration("ask-every", 0, "With --policy: the time between two rounds of asking the custodians for their words (default: --interval)"),
	}
}

// set reports whether custody was asked for at all.
func (f *sentinelCustodyFlags) set() bool {
	return *f.policy != "" || *f.operatorPub != "" || *f.operatorKID != "" || *f.amdCertChain != "" || *f.amdKDSURL != "" ||
		*f.vcekCacheDir != "" || *f.ca != "" || *f.insecureSimulated || *f.askEvery != 0
}

// custody reads the policy under the operator's key, holds it to this
// sentinel — it must name this sentinel's key and, when it pins the
// primary's TEE, the TEE this sentinel attests with — and returns the
// custodians as the sentinel deals to them.
func (f *sentinelCustodyFlags) custody(key *crypto.SigningKey, attestorKind tee.Provider, attestor tee.Producer) (*sentinel.CustodyConfig, failover.Policy, error) {
	switch {
	case *f.policy == "":
		return nil, failover.Policy{}, errors.New("the custodians are named by the operator's policy: pass --policy")
	case *f.operatorPub == "" || *f.operatorKID == "":
		return nil, failover.Policy{}, errors.New("--policy needs the operator's key it is verified under: --operator-pub and --operator-kid")
	case *f.askEvery < 0:
		return nil, failover.Policy{}, errors.New("--ask-every must not be negative")
	}
	operator, err := readSigningPublicKey(*f.operatorPub)
	if err != nil {
		return nil, failover.Policy{}, fmt.Errorf("--operator-pub: %w", err)
	}
	raw, err := os.ReadFile(*f.policy)
	if err != nil {
		return nil, failover.Policy{}, fmt.Errorf("--policy: %w", err)
	}
	pol, err := failover.Parse(raw, operator, *f.operatorKID)
	if err != nil {
		return nil, failover.Policy{}, fmt.Errorf("--policy: %w", err)
	}
	if pol.Custody == nil {
		return nil, failover.Policy{}, fmt.Errorf("--policy: policy serial %d names no custodians: its genome keys go to one release authority (--escrow-to)", pol.Serial)
	}
	named, id := pol.Sentinel()
	if mine := key.Public(); named.Suite != mine.Suite || !bytes.Equal(named.Bytes, mine.Bytes) {
		return nil, failover.Policy{}, fmt.Errorf("--policy: policy serial %d names the sentinel %s; this sentinel's key is %s", pol.Serial, id, sentinel.KeyID(mine))
	}
	if pol.PinsPrimary() {
		switch {
		case attestor == nil:
			return nil, failover.Policy{}, fmt.Errorf("--policy: policy serial %d pins the primary's %s TEE, and this sentinel attests nothing: pass --tee, or no record of it counts", pol.Serial, pol.Primary.Kind)
		case string(attestorKind) != pol.Primary.Kind || !pol.PrimaryAllows(attestor.Measurement()):
			return nil, failover.Policy{}, fmt.Errorf("--policy: policy serial %d pins the primary as %s at %v; this host is %s at %x: no record of this sentinel would count",
				pol.Serial, pol.Primary.Kind, pol.Primary.Measurements, attestorKind, attestor.Measurement())
		}
	}
	var chain []byte
	if *f.amdCertChain != "" {
		if chain, err = os.ReadFile(*f.amdCertChain); err != nil {
			return nil, failover.Policy{}, fmt.Errorf("--custodian-amd-cert-chain: %w", err)
		}
	}
	verifiers, err := pol.CustodianVerifiers(func(kind tee.Provider) *tee.VerifierSpec {
		switch {
		case kind == tee.ProviderSimulated && *f.insecureSimulated:
			return &tee.VerifierSpec{Provider: kind}
		case kind == tee.ProviderGCPSEVSNP && chain != nil:
			return &tee.VerifierSpec{Provider: kind, GCPSEV: tee.GCPSEVVerifierConfig{AMDRootPEM: chain, AMDKDSURL: *f.amdKDSURL, VCEKCacheDir: *f.vcekCacheDir}}
		}
		return nil
	})
	var custody *sentinel.CustodyConfig
	if err == nil {
		custody, err = pol.SentinelCustody(verifiers)
	}
	if err != nil {
		kinds := []string{}
		for _, m := range pol.Custody.Custodians {
			if !slices.Contains(kinds, m.Kind) {
				kinds = append(kinds, m.Kind)
			}
		}
		return nil, failover.Policy{}, fmt.Errorf("--policy: %w (the custodians are %v: a gcp-sev-snp custodian's reports are verified with --custodian-amd-cert-chain, a simulated one's only with --insecure-simulated-custodians)", err, kinds)
	}
	client, err := f.client()
	if err != nil {
		return nil, failover.Policy{}, err
	}
	custody.Ask, custody.AskEvery = sentinel.HTTPWords{Client: client}, *f.askEvery
	return custody, pol, nil
}

// client is the HTTP client the custodians are asked with: the system's
// roots, or the bundle --custodian-ca names.
func (f *sentinelCustodyFlags) client() (*http.Client, error) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ResponseHeaderTimeout: 10 * time.Second}
	if *f.ca != "" {
		pemBytes, err := os.ReadFile(*f.ca)
		if err != nil {
			return nil, fmt.Errorf("--custodian-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("--custodian-ca: %s holds no certificate", *f.ca)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: transport}, nil
}
