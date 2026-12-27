// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	records "github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// underCustody is a destination given the operator's policy in place of
// one authority's key: three custodians, any two of whom give a key.
type underCustody struct {
	*destination
	operator   *crypto.SigningKey
	custodians []*keys.InMemoryStore // each custodian's own signing keystore, by index from 1
}

func custodianID(i int) ids.KeyID { return ids.KeyID(fmt.Sprintf("custodian-%d", i)) }

// newUnderCustody writes the operator's key and returns the destination;
// policy signs a policy for it.
func newUnderCustody(t *testing.T) *underCustody {
	t.Helper()
	u := &underCustody{destination: newDestination(t)}
	var err error
	if u.operator, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(u.dir, "operator.pub"), u.operator.Public().Bytes)
	for i := 1; i <= 3; i++ {
		store := keys.NewInMemoryStore(shared_time.NewSystemClock())
		if _, err := store.GenerateSigning(custodianID(i), keys.PurposeSigningAuthority); err != nil {
			t.Fatal(err)
		}
		u.custodians = append(u.custodians, store)
	}
	return u
}

// policy signs a failover policy that names the three custodians and, as
// its standby, a simulated TEE at the given measurement; edit changes it
// before the operator signs. It returns the file.
func (u *underCustody) policy(t *testing.T, name string, measurement tee.Measurement, signer *crypto.SigningKey, edit func(p *failover.Policy)) string {
	t.Helper()
	sentinel, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	custody := &failover.Custody{Threshold: 2}
	for i := 1; i <= 3; i++ {
		vk, err := u.custodians[i-1].Resolve(custodianID(i), keys.PurposeSigningAuthority)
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
		custody.Custodians = append(custody.Custodians, failover.Custodian{
			Index: uint32(i), SigningKeyID: string(custodianID(i)), SigningPublicKey: vk.PublicKey, EscrowPublicKeyPEM: string(escrowPEM),
			Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(bytes.Repeat([]byte{byte(0x60 + i)}, 32))},
			AttestorPublicKey: bytes.Repeat([]byte{byte(i)}, 32), Endpoint: fmt.Sprintf("https://custodian-%d.example:8443", i), Place: fmt.Sprintf("site-%d", i),
		})
	}
	p := failover.Policy{
		Serial: 9, IssuedAt: time.Now().Add(-time.Minute).UTC(), NotAfter: time.Now().Add(time.Hour).UTC(),
		SentinelPublicKey: sentinel.Public().Bytes,
		Standby:           failover.Standby{Kind: string(tee.ProviderSimulated), Endpoint: "https://standby.example:8443", Measurements: []string{hex.EncodeToString(measurement)}},
		Triggers:          failover.Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 60},
		SigningKeyID:      "operator-1", Custody: custody,
	}
	if edit != nil {
		edit(&p)
	}
	signed, err := failover.Sign(p, signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(u.dir, name)
	writeFile(t, path, raw)
	return path
}

func (u *underCustody) config(policy string) Config {
	c := u.destination.config()
	c.SourceAuthority = SourceAuthorityConfig{}
	c.Custody = CustodyConfig{PolicyPath: policy, OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(u.dir, "operator.pub")}
	c.Genome = GenomeConfig{BundleDir: filepath.Join(u.dir, "outbox"), RestoreDir: filepath.Join(u.dir, "restored")}
	return c
}

// A destination given the operator's policy takes handshakes from its
// custodians and from no one else, says whom it takes shares from, and —
// holding no generation yet — has nothing to tell a custodian it is
// assembling.
func TestDaemon_UnderCustody(t *testing.T) {
	u := newUnderCustody(t)
	measurement := u.producer(t).Measurement()
	cfg := u.config(u.policy(t, "failover.json", measurement, u.operator, nil))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	r := start(t, cfg)

	resp, err := http.Get(r.url + "/v1/crosscloud/custody")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var view crosscloud.CustodyView
	if err := json.Unmarshal(body, &view); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("custody view: %d %s (%v)", resp.StatusCode, body, err)
	}
	if view.Threshold != 2 || len(view.Custodians) != 3 || view.Custodians[2].SigningKeyID != "custodian-3" || view.Custodians[2].Index != 3 || len(view.Keys) != 0 {
		t.Fatalf("view %+v", view)
	}

	handshake := func(signer keys.Signer, kid ids.KeyID) error {
		nonce := bytes.Repeat([]byte{7}, tee.NonceMinBytes)
		req := cchr.CrossCloudHandshakeRequest{
			SchemaVersion: cchr.SchemaVersionCurrent, RequestID: ids.RequestID("req-" + string(kid)), DecisionID: "dec-1",
			DestinationTEEKind: tee.ProviderSimulated, DestinationEndpoint: r.url, HandshakeNonce: nonce,
			KEMSuites: kms.PolicyForThisProcess().SuiteIDs(), InitiatedAt: time.Now().UTC(), SigningKeyID: kid,
			Signature: []byte{0}, AuditEventID: "evt-1",
		}
		if err := req.SignWith(signer); err != nil {
			t.Fatal(err)
		}
		_, err := r.d.receiver.HandleHandshakeRequest(req)
		return err
	}
	// A custodian of the policy is known; there is no generation here yet.
	if err := handshake(u.custodians[1], custodianID(2)); err == nil || !bytes.Contains([]byte(err.Error()), []byte("has no generation to assemble a key for")) {
		t.Fatalf("a custodian's handshake with nothing held: %v", err)
	}
	// The key of one authority is nobody's here.
	if err := handshake(u.authority, u.authKID); err == nil {
		t.Fatal("a handshake under a key that is no custodian's was answered")
	}

	// A custodian that asks what this destination holds whole is answered
	// under its TEE's report and under the operator's policy: nothing yet.
	raw, err := os.ReadFile(cfg.Custody.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := failover.Parse(raw, u.operator.Public(), "operator-1")
	if err != nil {
		t.Fatal(err)
	}
	_, sid := pol.Sentinel()
	vk, err := u.custodians[1].Resolve(custodianID(2), keys.PurposeSigningAuthority)
	if err != nil {
		t.Fatal(err)
	}
	pub := crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey}
	nonce := bytes.Repeat([]byte{9}, tee.NonceMinBytes)
	q, err := records.SignHoldingQuery(records.HoldingQuery{
		PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Sentinel: sid,
		Custodian: string(custodianID(2)), SigningKey: records.SigningKeyDigest(pub), Index: 2, Nonce: nonce, At: time.Now().UTC(),
	}, pub, func(msg []byte) ([]byte, error) {
		return u.custodians[1].Sign(custodianID(2), keys.PurposeSigningAuthority, msg)
	})
	if err != nil {
		t.Fatal(err)
	}
	question, err := records.EncodeHoldingQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post(r.url+"/v1/crosscloud/holding", "application/json", bytes.NewReader(question))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the question of what is held whole: %d %s", resp.StatusCode, body)
	}
	chip := u.producer(t)
	holding, _, err := records.ParseHolding(body, records.HoldingCheck{
		PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Sentinel: sid, Custodian: string(custodianID(2)), Nonce: nonce,
		Verifier: tee.NewSimulatedVerifier(chip.PublicKey(), measurement), Measurements: []string{hex.EncodeToString(measurement)},
	})
	if err != nil || holding.Whole != nil {
		t.Fatalf("the answer: %+v (%v)", holding, err)
	}
}

// What a destination is held to before it takes shares under a policy.
func TestNewDaemon_CustodyIsHeldToThePolicy(t *testing.T) {
	u := newUnderCustody(t)
	measurement := u.producer(t).Measurement()
	good := u.policy(t, "failover.json", measurement, u.operator, nil)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := tee.Measurement(bytes.Repeat([]byte{0x33}, len(measurement)))
	writeFile(t, filepath.Join(u.dir, "garbage.pub"), []byte("no key"))

	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"a policy the operator did not sign": {func(c *Config) { c.Custody.PolicyPath = u.policy(t, "forged.json", measurement, stranger, nil) }, "custody.policy_path"},
		"a policy of one authority": {func(c *Config) {
			c.Custody.PolicyPath = u.policy(t, "one.json", measurement, u.operator, func(p *failover.Policy) { p.Custody = nil })
		}, "names no custodians; a destination of one authority is configured with source_authority"},
		"a policy for another standby": {func(c *Config) { c.Custody.PolicyPath = u.policy(t, "elsewhere.json", other, u.operator, nil) }, "names as its standby a simulated at"},
		// A ring's policy (ADR 0044) is a fleet server's, which genome.ring
		// says this destination is: without it, none of the fleet's.
		"a policy with a fleet": {func(c *Config) {
			c.Custody.PolicyPath = u.policy(t, "fleet.json", measurement, u.operator, func(p *failover.Policy) { fleettest.Of(t, p) })
		}, "names a fleet; genome.ring says which of its servers this is"},
		"no policy file":               {func(c *Config) { c.Custody.PolicyPath = filepath.Join(u.dir, "absent.json") }, "custody.policy_path"},
		"no operator key":              {func(c *Config) { c.Custody.OperatorPublicKeyPath = filepath.Join(u.dir, "absent.pub") }, "custody.operator_public_key_path"},
		"an operator key that is none": {func(c *Config) { c.Custody.OperatorPublicKeyPath = filepath.Join(u.dir, "garbage.pub") }, "custody.operator_public_key_path"},
		"another operator's key ID":    {func(c *Config) { c.Custody.OperatorKeyID = "operator-2" }, "custody.policy_path"},
	} {
		cfg := u.config(good)
		tc.edit(&cfg)
		d, err := newDaemon(cfg, quietLog)
		if err == nil {
			_ = d.apiLn.Close()
			t.Errorf("%s: the daemon started", name)
			continue
		}
		if !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// And the configuration is refused before any of it is read.
	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"half a section":           {func(c *Config) { c.Custody.OperatorKeyID = "" }, "custody: policy_path, operator_kid and operator_public_key_path required"},
		"one authority beside it":  {func(c *Config) { c.SourceAuthority = u.destination.config().SourceAuthority }, "custody and source_authority are both given"},
		"no genome section":        {func(c *Config) { c.Genome = GenomeConfig{} }, "custody needs genome"},
		"neither, as before":       {func(c *Config) { c.Custody = CustodyConfig{} }, "source_authority.kid required"},
		"a policy path and no key": {func(c *Config) { c.Custody = CustodyConfig{PolicyPath: good} }, "custody: policy_path, operator_kid and operator_public_key_path required"},
	} {
		cfg := u.config(good)
		tc.edit(&cfg)
		if err := cfg.Validate(); err == nil || !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if word := custodyWord(failover.Policy{}); word != "none: one authority releases whole keys" {
		t.Errorf("the log's word for one authority: %q", word)
	}
}

// The profile decides whose keys a destination under custody takes: the
// operator's, the sentinel's and every custodian's are each held to it
// before the policy is acted on (ADR 0031).
func TestCustody_TheProfileDecidesWhoseKeysAreTaken(t *testing.T) {
	u := newUnderCustody(t)
	measurement := u.producer(t).Measurement()
	clock := shared_time.NewSystemClock()
	cnsa, err := kms.NewSignaturePolicyFromNames("cnsa", "")
	if err != nil {
		t.Fatal(err)
	}
	p384 := func() *crypto.SigningKey {
		k, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	operatorEC, sentinelEC := p384(), p384()
	ecPEM, err := operatorEC.Public().PEM()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(u.dir, "operator-ec.pem"), ecPEM)
	underEC := func(policy string) CustodyConfig {
		return CustodyConfig{PolicyPath: policy, OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(u.dir, "operator-ec.pem")}
	}
	sentinelOnEC := func(p *failover.Policy) {
		p.SentinelPublicKey, p.SentinelAlg = sentinelEC.Public().Bytes, crypto.SuiteECDSAP384SHA384
	}
	allOnEC := func(p *failover.Policy) {
		sentinelOnEC(p)
		for i := range p.Custody.Custodians {
			pub := p384().Public()
			p.Custody.Custodians[i].SigningPublicKey, p.Custody.Custodians[i].SigningAlg = pub.Bytes, crypto.SuiteECDSAP384SHA384
		}
	}

	for name, tc := range map[string]struct {
		cfg  CustodyConfig
		want string
	}{
		"the operator's key": {CustodyConfig{PolicyPath: u.policy(t, "ed.json", measurement, u.operator, nil), OperatorKeyID: "operator-1", OperatorPublicKeyPath: filepath.Join(u.dir, "operator.pub")},
			"operator key operator-1 is a ed25519 key, which the cnsa profile does not accept"},
		"the sentinel's key": {underEC(u.policy(t, "ec-operator.json", measurement, operatorEC, nil)), "the policy's sentinel key"},
		"a custodian's key":  {underEC(u.policy(t, "ec-sentinel.json", measurement, operatorEC, sentinelOnEC)), "custodian 1's signing key custodian-1 is a ed25519 key, which the cnsa profile does not accept"},
	} {
		if _, _, _, err := loadCustody(tc.cfg, cnsa, tee.ProviderSimulated, measurement, clock); err == nil || !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
			t.Errorf("%s under cnsa: %v", name, err)
		}
	}
	// The sentinel keys of a fleet's servers are held to the profile too.
	fleetOnEd := func(p *failover.Policy) { allOnEC(p); fleettest.Of(t, p) }
	if _, _, _, err := loadCustody(underEC(u.policy(t, "ec-fleet.json", measurement, operatorEC, fleetOnEd)), cnsa, tee.ProviderSimulated, measurement, clock); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("of fleet server 1 is a ed25519 key, which the cnsa profile does not accept")) {
		t.Errorf("a fleet's sentinel keys under cnsa: %v", err)
	}
	policy, resolver, custody, err := loadCustody(underEC(u.policy(t, "ec-all.json", measurement, operatorEC, allOnEC)), cnsa, tee.ProviderSimulated, measurement, clock)
	if err != nil {
		t.Fatalf("every key on P-384 under cnsa: %v", err)
	}
	if policy.Serial != 9 || custody.Threshold != 2 || len(custody.Custodians) != 3 || custody.Custodians["custodian-2"] != 2 {
		t.Fatalf("policy %d, custody %+v", policy.Serial, custody)
	}
	vk, err := resolver.Resolve("custodian-3", keys.PurposeSigningAuthority)
	if err != nil || vk.Suite != crypto.SuiteECDSAP384SHA384 {
		t.Fatalf("custodian three's key: %+v, %v", vk, err)
	}
	// A custodian's key is an authority's signing key, and nothing else.
	if _, err := resolver.Resolve("custodian-3", keys.PurposeSigningAudit); err == nil {
		t.Fatal("a custodian's key was resolved for another purpose")
	}
	if _, err := resolver.Resolve("custodian-9", keys.PurposeSigningAuthority); err == nil {
		t.Fatal("a key that is no custodian's was resolved")
	}
}
