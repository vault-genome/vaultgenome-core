// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// withReserve names one machine of the reserve, signing under "reserve-1"
// with the key spare holds.
func withReserve(t *testing.T, spare *keys.InMemoryStore) func(p *failover.Policy) {
	t.Helper()
	vk, err := spare.GenerateSigning("reserve-1", keys.PurposeSigningAuthority)
	if err != nil {
		t.Fatal(err)
	}
	esc, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	if err != nil {
		t.Fatal(err)
	}
	escrowPEM, err := escrow.PublicPEM(esc.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return func(p *failover.Policy) {
		custody := *p.Custody
		custody.Reserve = []failover.Custodian{{
			SigningKeyID: "reserve-1", SigningPublicKey: vk.PublicKey, EscrowPublicKeyPEM: string(escrowPEM),
			Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(bytes.Repeat([]byte{0x70}, 32))},
			AttestorPublicKey: bytes.Repeat([]byte{9}, 32), Endpoint: "https://reserve-1.example:8443", Place: "site-4",
		}}
		p.Custody = &custody
	}
}

// A set a lineage showed is heard machine by machine in the place the set
// gives it, with the lineage's re-dealings.
func TestCustody_TheSetALineageShowsIsHeardPlaceByPlace(t *testing.T) {
	members := []failover.Custodian{{Index: 1, SigningKeyID: "custodian-1"}, {Index: 2, SigningKeyID: "custodian-2"}, {Index: 3, SigningKeyID: "reserve-1"}}
	in := inForceOf(members, []string{"r1"})
	want := map[ids.KeyID]uint32{"custodian-1": 1, "custodian-2": 2, "reserve-1": 3}
	if len(in.Custodians) != len(want) || in.Custodians["custodian-1"] != 1 || in.Custodians["custodian-2"] != 2 || in.Custodians["reserve-1"] != 3 || len(in.Redealings) != 1 || in.Redealings[0] != "r1" {
		t.Fatalf("the set heard: %+v, want %+v by r1", in, want)
	}
}

// A policy that names a reserve has its set of custodians change without
// a new policy. A destination under it is given what verifies the
// machines' TEEs, or it does not start; given it, it takes the machine of
// the reserve's signature, holds the lineage its copy of the outbox keeps
// to the policy, and hears the machine of the reserve only once a lineage
// that holds brings it into the set in force. Under a policy with no
// reserve nothing of this is asked.
func TestCustody_AReserveHasTheDestinationFollowTheSetInForce(t *testing.T) {
	u := newUnderCustody(t)
	measurement := u.producer(t).Measurement()
	clock := shared_time.NewSystemClock()
	spare := keys.NewInMemoryStore(clock)
	policy := u.policy(t, "reserve.json", measurement, u.operator, withReserve(t, spare))
	sigPol, err := kms.NewSignaturePolicyFromNames("", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CustodyConfig{PolicyPath: policy, OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(u.dir, "operator.pub")}
	if _, _, _, err := loadCustody(cfg, sigPol, tee.ProviderSimulated, measurement, clock); err == nil || !strings.Contains(err.Error(), "custody.custodian_verifiers: policy serial 9 names a reserve") {
		t.Fatalf("a reserve and nothing to verify the machines' TEEs with: %v", err)
	}
	cfg.InsecureSimulatedCustodians = true
	_, resolver, custody, err := loadCustody(cfg, sigPol, tee.ProviderSimulated, measurement, clock)
	if err != nil {
		t.Fatal(err)
	}
	if custody.SetOf == nil || len(custody.Custodians) != 3 || custody.Custodians["reserve-1"] != 0 {
		t.Fatalf("custody under a policy with a reserve: %+v", custody)
	}
	if vk, err := resolver.Resolve("reserve-1", keys.PurposeSigningAuthority); err != nil || vk.KeyID != "reserve-1" {
		t.Fatalf("the machine of the reserve's key: %+v, %v", vk, err)
	}
	if _, err := custody.SetOf([]byte("junk")); err == nil || !strings.Contains(err.Error(), "a lineage that does not decode") {
		t.Fatalf("what is no lineage: %v", err)
	}
	_, _, plain, err := loadCustody(CustodyConfig{PolicyPath: u.policy(t, "plain.json", measurement, u.operator, nil), OperatorKeyID: "operator-1",
		OperatorPublicKeyPath: filepath.Join(u.dir, "operator.pub")}, sigPol, tee.ProviderSimulated, measurement, clock)
	if err != nil || plain.SetOf != nil {
		t.Fatalf("under a policy with no reserve: %+v, %v", plain, err)
	}

	// The daemon reads the lineage its copy of the outbox keeps: one that
	// does not hold is not taken, and the custody view says so; the machine
	// of the reserve, whose signature it takes, is no custodian here yet.
	dcfg := u.config(policy)
	dcfg.Custody.InsecureSimulatedCustodians = true
	if err := os.MkdirAll(dcfg.Genome.BundleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcfg.Genome.BundleDir, sentinel.LineageFile(9)), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	said := &lockedLog{}
	r := startTelling(t, dcfg, slog.New(slog.NewTextHandler(said, nil)))
	handshake := func(signer keys.Signer, kid ids.KeyID) error {
		req := cchr.CrossCloudHandshakeRequest{
			SchemaVersion: cchr.SchemaVersionCurrent, RequestID: ids.RequestID("req-" + string(kid)), DecisionID: "dec-1",
			DestinationTEEKind: tee.ProviderSimulated, DestinationEndpoint: r.url, HandshakeNonce: bytes.Repeat([]byte{7}, tee.NonceMinBytes),
			KEMSuites: kms.PolicyForThisProcess().SuiteIDs(), InitiatedAt: time.Now().UTC(), SigningKeyID: kid,
			Signature: []byte{0}, AuditEventID: "evt-1",
		}
		if err := req.SignWith(signer); err != nil {
			t.Fatal(err)
		}
		_, err := r.d.receiver.HandleHandshakeRequest(req)
		return err
	}
	if err := handshake(spare, "reserve-1"); err == nil || !strings.Contains(err.Error(), "no machine of the set in force signs under it") {
		t.Fatalf("the machine of the reserve before a lineage brings it in: %v", err)
	}
	resp, err := http.Get(r.url + "/v1/crosscloud/custody")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var view crosscloud.CustodyView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(view.LineageRefused, "a lineage that does not decode") || view.InForce != "" || len(view.Custodians) != 3 || view.Custodians[2].SigningKeyID != "custodian-3" {
		t.Fatalf("the custody view with a lineage that does not hold: %+v", view)
	}
	if !said.has(`msg="crosscloud: the lineage this destination's copy of the outbox keeps is not taken" err=`) {
		t.Fatalf("the daemon's log says nothing of it:\n%s", said)
	}
}
