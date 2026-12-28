// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// custodyFlags are the flags that name the custodians of a genome's key
// (ADR 0042), shared by `genome seal` and `sentinel watch`: the key is
// split into shares, one encapsulated to each custodian's escrow public
// key, and any --threshold of them give it back.
type custodyFlags struct {
	custodians repeatedFlag
	threshold  *int
}

func addCustodyFlags(fs *flag.FlagSet) *custodyFlags {
	f := &custodyFlags{}
	fs.Var(&f.custodians, "custodian-key", "A custodian's escrow public key (PEM): the key is split into shares, one encapsulated to each custodian (repeatable; the shares take the indices 1, 2, … in the order given)")
	f.threshold = fs.Int("threshold", 0, "With --custodian-key: how many custodians' shares give the key back (at least 2)")
	return f
}

// set reports whether custody was asked for at all.
func (f *custodyFlags) set() bool { return len(f.custodians) > 0 || *f.threshold != 0 }

// keys reads the custodians' escrow public keys in the order given, and
// holds them and the threshold to what a sharing needs.
func (f *custodyFlags) keys() ([]escrow.PublicKey, error) {
	if len(f.custodians) == 0 {
		return nil, errors.New("--threshold needs the custodians: pass --custodian-key for each")
	}
	if *f.threshold == 0 {
		return nil, errors.New("--custodian-key needs --threshold: how many custodians' shares give the key back")
	}
	pubs := make([]escrow.PublicKey, len(f.custodians))
	for i, path := range f.custodians {
		raw, err := os.ReadFile(path)
		if err == nil {
			pubs[i], err = escrow.ParsePublicPEM(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("--custodian-key %d: %w", i+1, err)
		}
	}
	if err := escrow.CheckCustodians(*f.threshold, pubs); err != nil {
		return nil, err
	}
	return pubs, nil
}

// custodianIdentity is what `sagvd identity` prints on a custodian's
// host, the parts a failover policy names the custodian by.
type custodianIdentity struct {
	AuthorityKID          string `json:"authority_kid"`
	AuthorityPublicKeyPEM string `json:"authority_public_key_pem"`
	TEEProvider           string `json:"tee_provider"`
	TEEMeasurementHex     string `json:"tee_measurement_hex"`
	TEEPublicKeyPEM       string `json:"tee_public_key_pem"`
	KeyEscrowPublicKeyPEM string `json:"key_escrow_public_key_pem"`
}

// custodianFromFlag reads one value of `failover issue --custodian` or
// `--reserve`: identity=FILE,endpoint=URL,place=NAME. The identity is the
// file `sagvd identity` printed on the machine — its signing key, its
// escrow key, its TEE and what that TEE attests — so that no key is
// copied by hand; the endpoint and the place are the operator's to say.
func custodianFromFlag(value string) (failover.Custodian, error) {
	parts := map[string]string{}
	for _, kv := range strings.Split(value, ",") {
		k, v, ok := strings.Cut(kv, "=")
		switch {
		case !ok || v == "":
			return failover.Custodian{}, fmt.Errorf("%q: want identity=FILE,endpoint=URL,place=NAME", value)
		case k != "identity" && k != "endpoint" && k != "place":
			return failover.Custodian{}, fmt.Errorf("%q: %q is not one of identity, endpoint, place", value, k)
		case parts[k] != "":
			return failover.Custodian{}, fmt.Errorf("%q: %s is given twice", value, k)
		}
		parts[k] = v
	}
	if len(parts) != 3 {
		return failover.Custodian{}, fmt.Errorf("%q: want identity=FILE,endpoint=URL,place=NAME, all three", value)
	}
	raw, err := os.ReadFile(parts["identity"])
	if err != nil {
		return failover.Custodian{}, err
	}
	var id custodianIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return failover.Custodian{}, fmt.Errorf("%s: not what `sagvd identity` prints: %w", parts["identity"], err)
	}
	switch {
	case id.AuthorityKID == "" || id.AuthorityPublicKeyPEM == "":
		return failover.Custodian{}, fmt.Errorf("%s: no signing key (authority_kid, authority_public_key_pem): not what `sagvd identity` prints", parts["identity"])
	case id.TEEProvider == "" || id.TEEMeasurementHex == "":
		return failover.Custodian{}, fmt.Errorf("%s: no TEE and measurement (tee_provider, tee_measurement_hex)", parts["identity"])
	case id.KeyEscrowPublicKeyPEM == "":
		return failover.Custodian{}, fmt.Errorf("%s: the host has no escrow key yet (key_escrow_public_key_pem): make one on it with `sagvd escrow-provision` and print its identity again", parts["identity"])
	}
	signing, err := crypto.ParsePublicKeyFile([]byte(id.AuthorityPublicKeyPEM))
	if err != nil {
		return failover.Custodian{}, fmt.Errorf("%s: authority_public_key_pem: %w", parts["identity"], err)
	}
	m := failover.Custodian{
		SigningKeyID:       id.AuthorityKID,
		SigningPublicKey:   signing.Bytes,
		SigningAlg:         crypto.RecordAlg(signing.Suite),
		EscrowPublicKeyPEM: id.KeyEscrowPublicKeyPEM,
		Kind:               id.TEEProvider,
		Measurements:       []string{strings.ToLower(id.TEEMeasurementHex)},
		Endpoint:           parts["endpoint"],
		Place:              parts["place"],
	}
	if id.TEEProvider == string(tee.ProviderSimulated) {
		attestor, err := crypto.ParsePublicKeyFile([]byte(id.TEEPublicKeyPEM))
		if err != nil || attestor.Suite != crypto.SuiteEd25519 {
			return failover.Custodian{}, fmt.Errorf("%s: a simulated TEE is pinned by its attestation key (tee_public_key_pem, Ed25519)", parts["identity"])
		}
		m.AttestorPublicKey = attestor.Bytes
	}
	return m, nil
}

// custodyFromFlags builds a policy's custody from --custodian, --reserve
// and --threshold; nil when none was given. What the set must be — the
// threshold, the places, the families — is the policy's to hold it to
// when it is signed.
func custodyFromFlags(custodians, reserve []string, threshold, retain int, life, lost time.Duration) (*failover.Custody, error) {
	switch {
	case len(custodians) == 0 && len(reserve) == 0 && threshold == 0 && retain == 0 && life == 0 && lost == 0:
		return nil, nil
	case len(custodians) == 0:
		return nil, errors.New("--threshold, --reserve, --retain-generations, --decision-life and --lost-after go with the custodians: pass --custodian for each")
	case threshold == 0:
		return nil, errors.New("--custodian needs --threshold: how many custodians' shares give a genome key back")
	case life < 0 || life%time.Second != 0:
		return nil, fmt.Errorf("--decision-life %s: a whole number of seconds, and not negative", life)
	case lost < 0 || lost%time.Second != 0:
		return nil, fmt.Errorf("--lost-after %s: a whole number of seconds, and not negative", lost)
	}
	c := &failover.Custody{Threshold: threshold, RetainGenerations: retain, DecisionSeconds: int64(life / time.Second), LostSeconds: int64(lost / time.Second)}
	for i, v := range custodians {
		m, err := custodianFromFlag(v)
		if err != nil {
			return nil, fmt.Errorf("--custodian %d: %w", i+1, err)
		}
		m.Index = uint32(i + 1)
		c.Custodians = append(c.Custodians, m)
	}
	for i, v := range reserve {
		m, err := custodianFromFlag(v)
		if err != nil {
			return nil, fmt.Errorf("--reserve %d: %w", i+1, err)
		}
		c.Reserve = append(c.Reserve, m)
	}
	return c, nil
}

// describeCustodian is one line of `failover verify` for a custodian or a
// machine of the reserve.
func describeCustodian(m failover.Custodian) string {
	escrowKey := "?"
	if pub, err := m.EscrowKey(); err == nil {
		escrowKey = fmt.Sprintf("%s (%s)", escrow.KeyTag(pub), pub.Suite())
	}
	return fmt.Sprintf("%s (%s), escrow key %s, %s, measurements %s, place %s, %s",
		m.SigningKeyID, m.SigningKey().Suite, escrowKey, m.Kind, strings.Join(m.Measurements, ", "), m.Place, m.Endpoint)
}
