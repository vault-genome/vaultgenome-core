// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// lineages holds a lineage to the policy as the test knows them: by its
// bytes, the set it shows in force.
type lineages map[string]crosscloud.InForce

func (l lineages) setOf(raw []byte) (crosscloud.InForce, error) {
	in, ok := l[string(raw)]
	if !ok {
		return crosscloud.InForce{}, errors.New("a lineage the policy does not hold")
	}
	return in, nil
}

// machines signs under the keys of the policy's custodians and of the
// machine of its reserve, and resolves them as a fleet server does.
func machines(t *testing.T) *keys.InMemoryStore {
	t.Helper()
	store := keys.NewInMemoryStore(shared_time.NewSystemClock())
	for _, kid := range []ids.KeyID{"custodian-1", "custodian-2", "custodian-3", "reserve-1"} {
		_, err := store.GenerateSigning(kid, keys.PurposeSigningAuthority)
		must(t, err)
	}
	return store
}

// handshake is the handshake of the machine signing under kid, carrying
// lineage when it is not nil.
func handshake(t *testing.T, store *keys.InMemoryStore, kid ids.KeyID, lineage []byte) cchr.CrossCloudHandshakeRequest {
	t.Helper()
	req := cchr.CrossCloudHandshakeRequest{
		SchemaVersion: cchr.SchemaVersionCurrent, RequestID: ids.RequestID("req-" + string(kid)), DecisionID: "dec-1",
		DestinationTEEKind: tee.ProviderSimulated, DestinationEndpoint: "https://fleet-server-2.example:8443",
		HandshakeNonce: bytes.Repeat([]byte{7}, tee.NonceMinBytes), KEMSuites: kms.PolicyForThisProcess().SuiteIDs(),
		InitiatedAt: time.Now().UTC(), SigningKeyID: kid, Signature: []byte{0}, AuditEventID: "evt-1",
	}
	if lineage != nil {
		req.SchemaVersion, req.CustodyLineage = cchr.SchemaVersionLineage, lineage
	}
	must(t, req.SignWith(store))
	return req
}

// Under a policy whose set of custodians changes, the receiver of the turn
// the server takes the move of follows the set in force (ADR 0044, decision
// 9): the lineage its copy of the turn's primary's chain keeps, and the one a
// custodian carries in its handshake, which it keeps in that copy before
// the set it shows is heard. The machine that was replaced is heard no
// more, and the machine that came in is. Without SetOf the server follows
// no set in force, and a handshake that carries a lineage is refused.
func TestServer_FollowsTheSetInForce(t *testing.T) {
	store := machines(t)
	known := lineages{"lineage-r1": {Custodians: map[ids.KeyID]uint32{"reserve-1": 1, "custodian-2": 2, "custodian-3": 3}, Redealings: []string{"r1"}}}
	refusedAsNoMember := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "no machine of the set in force signs under it")
	}
	serve := func(edit func(c *Config)) (*Server, Config) {
		t.Helper()
		c := config(t, &shown{primary: 1})
		c.Signers = store
		if edit != nil {
			edit(&c)
		}
		s, err := New(c)
		must(t, err)
		t.Cleanup(s.Close)
		return s, c
	}

	// No SetOf: the custodians are the policy's for good.
	s, _ := serve(nil)
	if _, err := s.Receiver().HandleHandshakeRequest(handshake(t, store, "reserve-1", []byte("lineage-r1"))); err == nil || !strings.Contains(err.Error(), "this destination follows no set in force") {
		t.Fatalf("a lineage to a server that follows no set: %v", err)
	}
	if _, err := s.Receiver().HandleHandshakeRequest(handshake(t, store, "reserve-1", nil)); !refusedAsNoMember(err) {
		t.Fatalf("the machine of the reserve under the policy's own set: %v", err)
	}

	// The lineage the copy of the turn's primary's chain keeps.
	s, _ = serve(func(c *Config) {
		c.SetOf = known.setOf
		dir := c.ChainDir(1, 0)
		must(t, os.MkdirAll(dir, 0o700))
		must(t, os.WriteFile(filepath.Join(dir, sentinel.LineageFile(c.PolicySerial)), []byte("lineage-r1"), 0o600))
	})
	if _, err := s.Receiver().HandleHandshakeRequest(handshake(t, store, "custodian-1", nil)); !refusedAsNoMember(err) {
		t.Fatalf("the machine that was replaced: %v", err)
	}
	if _, err := s.Receiver().HandleHandshakeRequest(handshake(t, store, "reserve-1", nil)); refusedAsNoMember(err) {
		t.Fatalf("the machine that came in: %v", err)
	}
	if view, _ := s.Receiver().CustodyView(); view.InForce != "r1" || view.LineageRefused != "" || len(view.Custodians) != 3 {
		t.Fatalf("the set the copy's lineage shows: %+v", view)
	}

	// Why the one the copy keeps is not taken is in this server's own log.
	book := &logBook{}
	s, _ = serve(func(c *Config) {
		c.SetOf, c.Logger = known.setOf, slog.New(slog.NewTextHandler(book, nil))
		dir := c.ChainDir(1, 0)
		must(t, os.MkdirAll(dir, 0o700))
		must(t, os.WriteFile(filepath.Join(dir, sentinel.LineageFile(c.PolicySerial)), []byte("lineage-r9"), 0o600))
	})
	_, _ = s.Receiver().HandleHandshakeRequest(handshake(t, store, "custodian-1", nil))
	if n := book.count(`copy of the outbox keeps is not taken" err="a lineage the policy does not hold"`); n != 1 {
		t.Fatalf("this server's log says %d times why the lineage is not taken: %s", n, &book.b)
	}

	// The lineage a custodian carries, kept in the copy before its set is
	// heard: it is in the copy afterwards, and the machine that came in is
	// heard by it.
	s, c := serve(func(c *Config) { c.SetOf = known.setOf })
	if _, err := s.Receiver().HandleHandshakeRequest(handshake(t, store, "reserve-1", []byte("lineage-r1"))); refusedAsNoMember(err) {
		t.Fatalf("the machine that came in, carrying its lineage: %v", err)
	}
	kept, err := os.ReadFile(filepath.Join(c.ChainDir(1, 0), sentinel.LineageFile(c.PolicySerial)))
	if err != nil || string(kept) != "lineage-r1" {
		t.Fatalf("the lineage kept in the copy of turn 0's chain: %q, %v", kept, err)
	}
	if view, _ := s.Receiver().CustodyView(); view.InForce != "r1" {
		t.Fatalf("the set the carried lineage shows: %+v", view)
	}
}
