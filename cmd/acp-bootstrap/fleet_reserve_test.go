// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A policy of a fleet that names a reserve of custodians has the set in
// force change without a new policy, under the fleet as under one standby,
// and that set is the ring's, not a turn's (ADR 0044, decision 9). A fleet
// server under it is given what verifies the machines' TEEs, or it does not
// start; given it, the receiver of the turn it takes the move of holds the
// lineage its copy of that turn's primary's chain keeps to the policy, and
// hears the machine of the reserve only once a lineage that holds brings it
// into the set in force. Under a fleet with no reserve nothing of this is
// given.
func TestFleet_AReserveHasTheServerFollowTheSetInForce(t *testing.T) {
	clock := shared_time.NewSystemClock()
	spare := keys.NewInMemoryStore(clock)
	f := newAFleet(t, withReserve(t, spare))
	sigPol, err := kms.NewSignaturePolicyFromNames("", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CustodyConfig{PolicyPath: f.policy, OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(f.dir, "operator.pub")}
	if _, _, _, err := loadCustody(cfg, sigPol, tee.ProviderSimulated, f.measurement, clock); err == nil || !strings.Contains(err.Error(), "custody.custodian_verifiers: policy serial 9 names a reserve") {
		t.Fatalf("a fleet, a reserve, and nothing to verify the machines' TEEs with: %v", err)
	}
	cfg.InsecureSimulatedCustodians = true
	_, resolver, custody, err := loadCustody(cfg, sigPol, tee.ProviderSimulated, f.measurement, clock)
	if err != nil {
		t.Fatal(err)
	}
	if custody.SetOf == nil || len(custody.Custodians) != 3 || custody.Custodians["reserve-1"] != 0 {
		t.Fatalf("custody under a fleet with a reserve: %+v", custody)
	}
	if vk, err := resolver.Resolve("reserve-1", keys.PurposeSigningAuthority); err != nil || vk.KeyID != "reserve-1" {
		t.Fatalf("the machine of the reserve's key: %+v, %v", vk, err)
	}
	plain := newAFleet(t, nil)
	_, _, none, err := loadCustody(CustodyConfig{PolicyPath: plain.policy, OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(plain.dir, "operator.pub"),
		InsecureSimulatedCustodians: true}, sigPol, tee.ProviderSimulated, plain.measurement, clock)
	if err != nil || none.SetOf != nil {
		t.Fatalf("under a fleet with no reserve: %+v, %v", none, err)
	}

	// The copy of the chain of turn 0, whose primary is fleet server 1,
	// keeps a lineage that does not hold: it is not taken, and the custody
	// view says so; the machine of the reserve, whose signature the server
	// takes, is no custodian here yet.
	policy := f.fleetPolicy(t)
	first, ok := policy.FleetServer(1)
	if !ok {
		t.Fatal("the policy names no fleet server 1")
	}
	key, _ := first.SentinelKey()
	c := f.config()
	chainDir, _ := chainsIn(c.Genome.Ring.ChainsDir, policy)
	copied := chainDir(sentinel.KeyID(key), 0)
	if err := os.MkdirAll(copied, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, sentinel.LineageFile(9)), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	said := &lockedLog{}
	r := startTelling(t, c, slog.New(slog.NewTextHandler(said, nil)))
	if turn, primary := r.d.fleet.receive.Taking(); turn != 0 || primary != 1 {
		t.Fatalf("it takes the move of turn %d on fleet server %d", turn, primary)
	}
	receiver := r.d.fleet.receive.Receiver()
	req := cchr.CrossCloudHandshakeRequest{
		SchemaVersion: cchr.SchemaVersionCurrent, RequestID: "req-reserve-1", DecisionID: "dec-1",
		DestinationTEEKind: tee.ProviderSimulated, DestinationEndpoint: r.url, HandshakeNonce: bytes.Repeat([]byte{7}, tee.NonceMinBytes),
		KEMSuites: kms.PolicyForThisProcess().SuiteIDs(), InitiatedAt: time.Now().UTC(), SigningKeyID: ids.KeyID("reserve-1"),
		Signature: []byte{0}, AuditEventID: "evt-1",
	}
	if err := req.SignWith(spare); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.HandleHandshakeRequest(req); err == nil || !strings.Contains(err.Error(), "no machine of the set in force signs under it") {
		t.Fatalf("the machine of the reserve before a lineage brings it in: %v", err)
	}
	view, ok := receiver.CustodyView()
	if !ok {
		t.Fatal("the receiver of the turn has no custody view")
	}
	if !strings.Contains(view.LineageRefused, "a lineage that does not decode") || view.InForce != "" || len(view.Custodians) != 3 || view.Custodians[2].SigningKeyID != "custodian-3" {
		t.Fatalf("the custody view with a lineage that does not hold: %+v", view)
	}
	if !said.has(`msg="crosscloud: the lineage this destination's copy of the outbox keeps is not taken" err=`) {
		t.Fatalf("the daemon's log says nothing of it:\n%s", said)
	}
}
