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
	policy, operatorPub, operatorKID *string
	verifiers                        *string
	ca                               *string
	insecureSimulated                *bool
	askEvery                         *time.Duration
}

func addSentinelCustodyFlags(fs *flag.FlagSet) *sentinelCustodyFlags {
	return &sentinelCustodyFlags{
		policy:            fs.String("policy", "", "The operator's signed failover policy that names the custodians (ADR 0042): every genome key is split into shares, one for each custodian (this, or --escrow-to, is required)"),
		operatorPub:       fs.String("operator-pub", "", "With --policy: the operator's public key the policy is verified under: PEM, or 32 raw bytes (Ed25519)"),
		operatorKID:       fs.String("operator-kid", "", "With --policy: the operator key ID the policy must name as its signer"),
		verifiers:         fs.String("custodian-verifiers", "", "With --policy: the verifier registry file the custodians' reports are verified with — the file the custodians' own crosscloud.verifier_registry_path names, with an entry for each kind of TEE among them"),
		ca:                fs.String("custodian-ca", "", "With --policy: the CA bundle (PEM) the custodians' endpoints are verified under (default: the system's)"),
		insecureSimulated: fs.Bool("insecure-simulated-custodians", false, "With --policy: accept custodians whose TEE is simulated (a key from a file signs their reports); tests only"),
		askEvery:          fs.Duration("ask-every", 0, "With --policy: the time between two rounds of asking the custodians for their words (default: --interval)"),
	}
}

// set reports whether custody was asked for at all.
func (f *sentinelCustodyFlags) set() bool {
	return *f.policy != "" || *f.operatorPub != "" || *f.operatorKID != "" || *f.verifiers != "" || *f.ca != "" ||
		*f.insecureSimulated || *f.askEvery != 0
}

// custody reads the policy under the operator's key, holds it to this
// sentinel, and returns the custodians as the sentinel deals to them. The
// policy must name this sentinel's key: as the primary's sentinel — then,
// when it pins the primary's TEE, with the TEE this sentinel attests with
// — or as the standby's own (ADR 0041), which is always pinned to the
// standby's TEE. The third result says which of the two it is: the
// standby's own sentinel goes on after a failover, and seals its first
// generation once it holds the words of as many custodians as give a key
// back (ADR 0042, step 9a).
func (f *sentinelCustodyFlags) custody(key *crypto.SigningKey, attestorKind tee.Provider, attestor tee.Producer) (*sentinel.CustodyConfig, failover.Policy, bool, error) {
	fail := func(err error) (*sentinel.CustodyConfig, failover.Policy, bool, error) {
		return nil, failover.Policy{}, false, err
	}
	switch {
	case *f.policy == "":
		return fail(errors.New("the custodians are named by the operator's policy: pass --policy"))
	case *f.operatorPub == "" || *f.operatorKID == "":
		return fail(errors.New("--policy needs the operator's key it is verified under: --operator-pub and --operator-kid"))
	case *f.askEvery < 0:
		return fail(errors.New("--ask-every must not be negative"))
	}
	operator, err := readSigningPublicKey(*f.operatorPub)
	if err != nil {
		return fail(fmt.Errorf("--operator-pub: %w", err))
	}
	raw, err := os.ReadFile(*f.policy)
	if err != nil {
		return fail(fmt.Errorf("--policy: %w", err))
	}
	pol, err := failover.Parse(raw, operator, *f.operatorKID)
	if err != nil {
		return fail(fmt.Errorf("--policy: %w", err))
	}
	// A policy with a fleet is a ring's (ADR 0044). This sentinel deals to
	// the custodians of a policy with one primary and one standby.
	if err := pol.OneStandby(); err != nil {
		return fail(fmt.Errorf("--policy: %w", err))
	}
	if pol.Custody == nil {
		return fail(fmt.Errorf("--policy: policy serial %d names no custodians: its genome keys go to one release authority (--escrow-to)", pol.Serial))
	}
	mine := key.Public()
	same := func(k crypto.SuitePublicKey) bool { return k.Suite == mine.Suite && bytes.Equal(k.Bytes, mine.Bytes) }
	named, id := pol.Sentinel()
	standbyKey, standbyID, continues := pol.StandbySentinel()
	standby := false
	switch {
	case same(named):
		if pol.PinsPrimary() {
			switch {
			case attestor == nil:
				return fail(fmt.Errorf("--policy: policy serial %d pins the primary's %s TEE, and this sentinel attests nothing: pass --tee, or no record of it counts", pol.Serial, pol.Primary.Kind))
			case string(attestorKind) != pol.Primary.Kind || !pol.PrimaryAllows(attestor.Measurement()):
				return fail(fmt.Errorf("--policy: policy serial %d pins the primary as %s at %v; this host is %s at %x: no record of this sentinel would count",
					pol.Serial, pol.Primary.Kind, pol.Primary.Measurements, attestorKind, attestor.Measurement()))
			}
		}
	case continues && same(standbyKey):
		// The standby's own sentinel: its records count only with the
		// report of the standby's TEE, at a measurement the policy pins for
		// it.
		standby = true
		switch {
		case attestor == nil:
			return fail(fmt.Errorf("--policy: policy serial %d names this sentinel the standby's own, whose records count only with the report of the standby's %s TEE, and this sentinel attests nothing: pass --tee", pol.Serial, pol.Standby.Kind))
		case string(attestorKind) != pol.Standby.Kind || !pol.StandbySentinelAllows(attestor.Measurement()):
			return fail(fmt.Errorf("--policy: policy serial %d pins the standby's sentinel as %s at %v; this host is %s at %x: no record of this sentinel would count",
				pol.Serial, pol.Standby.Kind, pol.Standby.Sentinel.Measurements, attestorKind, attestor.Measurement()))
		}
	case continues:
		return fail(fmt.Errorf("--policy: policy serial %d names the sentinel %s and the standby's sentinel %s; this sentinel's key is %s", pol.Serial, id, standbyID, sentinel.KeyID(mine)))
	default:
		return fail(fmt.Errorf("--policy: policy serial %d names the sentinel %s; this sentinel's key is %s", pol.Serial, id, sentinel.KeyID(mine)))
	}
	anchors, err := f.anchors()
	if err != nil {
		return fail(err)
	}
	// Every machine the policy names, its reserve with its custodians: a
	// machine of the reserve deals with the sentinel once a replacement has
	// brought it into the set in force (ADR 0042, decision 9).
	machines, err := pol.MachineVerifiers(anchors)
	var custody *sentinel.CustodyConfig
	if err == nil {
		custody, err = pol.SentinelCustody(machines)
	}
	if err != nil {
		kinds := []string{}
		for _, m := range append(slices.Clone(pol.Custody.Custodians), pol.Custody.Reserve...) {
			if !slices.Contains(kinds, m.Kind) {
				kinds = append(kinds, m.Kind)
			}
		}
		return fail(fmt.Errorf("--policy: %w (the custodians and the machines of the reserve are %v: their reports are verified with the entries of --custodian-verifiers, one for each kind, and a simulated one's only with --insecure-simulated-custodians)", err, kinds))
	}
	client, err := f.client()
	if err != nil {
		return fail(err)
	}
	custody.Ask, custody.AskEvery = sentinel.HTTPWords{Client: client}, *f.askEvery
	custody.Lineage = sentinel.HTTPLineage{Client: client}
	if standby {
		// After a failover the custodians have moved their shares off the
		// escrow keys of the policy, and may have destroyed them: the first
		// generation sealed here waits for the words of as many custodians
		// as give a key back.
		custody.WordsBeforeFirstSeal = pol.Custody.Threshold
		// And every word it takes names, as the generation restored, the
		// one its chain goes on from (ADR 0042, decision 11).
		custody.Continues = true
	}
	return custody, pol, standby, nil
}

// anchors is what verifies a report of each kind of TEE among the
// custodians: the entry of that kind in the registry --custodian-verifiers
// names. It is the file the custodians verify one another's words with
// (crosscloud.verifier_registry_path on their hosts), read by the reader
// they read it with, so a word the sentinel takes is one the custodians
// take: the same chain, the same floor, the same boots. A simulated
// custodian has no anchors and needs no entry: --insecure-simulated-custodians
// alone accepts one, and nothing else does.
func (f *sentinelCustodyFlags) anchors() (func(tee.Provider) *tee.VerifierSpec, error) {
	var specs []tee.RegistrySpec
	if *f.verifiers != "" {
		var err error
		specs, err = tee.LoadRegistrySpecs(*f.verifiers, *f.insecureSimulated)
		switch {
		case errors.Is(err, tee.ErrSimulatedEntry):
			return nil, fmt.Errorf("--custodian-verifiers: %w: accepted only with --insecure-simulated-custodians, for development and tests", err)
		case err != nil:
			return nil, fmt.Errorf("--custodian-verifiers: %w", err)
		}
	}
	entry := tee.Anchors(specs)
	return func(kind tee.Provider) *tee.VerifierSpec {
		if anchor := entry(kind); anchor != nil {
			return anchor
		}
		if kind == tee.ProviderSimulated && *f.insecureSimulated {
			return &tee.VerifierSpec{Provider: kind}
		}
		return nil
	}, nil
}

// client is the HTTP client the custodians are asked with: the system's
// roots, or the bundle --custodian-ca names. It follows no redirect: a
// custodian answers at the endpoint the operator's policy names, and an
// answer that sends the sentinel to another address is that answer, with
// its status, and no request to the other address.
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
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
