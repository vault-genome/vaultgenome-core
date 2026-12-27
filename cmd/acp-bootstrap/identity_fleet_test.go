// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A server of a fleet prints, from its own configuration, what its entry
// in the operator's fleet list pins (acpctl failover issue --fleet-server
// identity=): its TEE and measurement, the key its simulated reports are
// signed with, and its sentinel's key — the one genome.ring's seed gives,
// under the suite asked for. A simulated report names no chip and no
// provider. A host whose configuration names no genome.ring is no server
// of a fleet; a suite this build does not know is refused, and so is a key
// file of another suite than the one asked for. The family is named as the
// daemon runs it, however the configuration spells it.
func TestIdentity_AServerOfAFleetPrintsWhatItsFleetEntryPins(t *testing.T) {
	f := newAFleet(t, nil)
	cfgPath := filepath.Join(f.dir, "fleet-config.json")
	b, err := json.Marshal(f.config())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfgPath, b)

	var out strings.Builder
	if err := runIdentity([]string{"-config", cfgPath, "-fleet"}, &out); err != nil {
		t.Fatal(err)
	}
	var id fleetServerIdentity
	if err := json.Unmarshal([]byte(out.String()), &id); err != nil {
		t.Fatalf("identity -fleet output is not JSON: %v\n%s", err, out.String())
	}
	p := f.producer(t)
	own := f.own.Public()
	ownPEM, err := own.PEM()
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case id.TEE != "simulated" || id.MeasurementHex != fmt.Sprintf("%x", p.Measurement()):
		t.Fatalf("identity -fleet %+v: not the producer's TEE and measurement", id)
	case id.SentinelKeyID != sentinel.KeyID(own) || id.SentinelPublicKeyPEM != string(ownPEM) || id.SentinelSignatureSuite != string(crypto.SuiteEd25519):
		t.Fatalf("identity -fleet %+v: not the sentinel key genome.ring names, %s", id, sentinel.KeyID(own))
	case id.ChipIDHex != "" || id.CSPID != "":
		t.Fatalf("identity -fleet %+v: a simulated report names no chip and no provider", id)
	}
	pemPath := filepath.Join(f.dir, "fleet-attestor.pem")
	writeFile(t, pemPath, []byte(id.AttestorPublicKeyPEM))
	if pub, err := loadAttestorPubKey(pemPath); err != nil || string(pub) != string(p.PublicKey()) {
		t.Fatalf("the attestation key printed does not load back as the producer's: %v", err)
	}

	if err := runIdentity([]string{"-config", cfgPath, "-fleet", "-signature-suite", "no-such-suite"}, io.Discard); err == nil || !strings.Contains(err.Error(), "-signature-suite") {
		t.Fatalf("identity -fleet under a suite this build does not know: %v", err)
	}

	// A sentinel key of another suite is printed under the suite named, and
	// a key file of another suite than the one named is refused.
	p384, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	if err != nil {
		t.Fatal(err)
	}
	file, err := p384.KeyFileBytes()
	if err != nil {
		t.Fatal(err)
	}
	p384Seed := filepath.Join(f.dir, "sentinel-p384.key")
	writeFile(t, p384Seed, file)
	c := f.config()
	c.Genome.Ring.SentinelKey = p384Seed
	p384Cfg := filepath.Join(f.dir, "fleet-config-p384.json")
	if b, err = json.Marshal(c); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p384Cfg, b)
	out.Reset()
	if err := runIdentity([]string{"-config", p384Cfg, "-fleet", "-signature-suite", string(crypto.SuiteECDSAP384SHA384)}, &out); err != nil {
		t.Fatal(err)
	}
	var under fleetServerIdentity
	if err := json.Unmarshal([]byte(out.String()), &under); err != nil {
		t.Fatalf("identity -fleet output is not JSON: %v\n%s", err, out.String())
	}
	if under.SentinelKeyID != sentinel.KeyID(p384.Public()) || under.SentinelSignatureSuite != string(crypto.SuiteECDSAP384SHA384) {
		t.Fatalf("identity -fleet -signature-suite %s: %+v; the key genome.ring names is %s", crypto.SuiteECDSAP384SHA384, under, sentinel.KeyID(p384.Public()))
	}
	if err := runIdentity([]string{"-config", p384Cfg, "-fleet"}, io.Discard); err == nil {
		t.Fatal("identity -fleet read a key file of ecdsa-p384-sha384 as an ed25519 seed")
	}

	// The family is printed by the name the daemon runs it under, however
	// the configuration spells it: the name the fleet entry pins.
	spelled := f.config()
	spelled.TEE.Provider = "Simulated"
	spelledCfg := filepath.Join(f.dir, "fleet-config-spelled.json")
	if b, err = json.Marshal(spelled); err != nil {
		t.Fatal(err)
	}
	writeFile(t, spelledCfg, b)
	out.Reset()
	if err := runIdentity([]string{"-config", spelledCfg, "-fleet"}, &out); err != nil {
		t.Fatal(err)
	}
	var named fleetServerIdentity
	if err := json.Unmarshal([]byte(out.String()), &named); err != nil || named.TEE != "simulated" {
		t.Fatalf("identity -fleet of a configuration that spells the family %q: %+v, %v", spelled.TEE.Provider, named, err)
	}
	dst := newDestination(t)
	plain := filepath.Join(dst.dir, "config.json")
	if b, err = json.Marshal(dst.config()); err != nil {
		t.Fatal(err)
	}
	writeFile(t, plain, b)
	if err := runIdentity([]string{"-config", plain, "-fleet"}, io.Discard); err == nil || !strings.Contains(err.Error(), "genome.ring") {
		t.Fatalf("identity -fleet of a host that is no server of a fleet: %v", err)
	}
}
