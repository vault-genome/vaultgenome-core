// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// machine is a custodian, or a machine of the reserve, as a policy names
// it: a simulated TEE at an address and in a place of its own, with a
// signing key and an escrow key made for it.
func machine(t *testing.T, name, place string) Custodian {
	t.Helper()
	signing, _ := operatorKey(t)
	attestor, _ := operatorKey(t)
	esc, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	pemBytes, err := escrow.PublicPEM(esc.PublicKey())
	must(t, err)
	return Custodian{
		SigningKeyID:       name,
		SigningPublicKey:   signing.Bytes,
		EscrowPublicKeyPEM: string(pemBytes),
		Kind:               string(tee.ProviderSimulated),
		Measurements:       []string{hex.EncodeToString(bytes.Repeat([]byte{0x7c}, 32))},
		AttestorPublicKey:  attestor.Bytes,
		Endpoint:           "https://" + name + ".example:8443",
		Place:              place,
	}
}

// onHardware makes m a machine of a hardware family.
func onHardware(m *Custodian, kind tee.Provider) {
	m.Kind, m.Measurements, m.AttestorPublicKey = string(kind), []string{strings.Repeat("ab", 48)}, nil
}

// custodyOf is a custody of threshold of the n custodians named c1, c2, …
// in the places site-1, site-2, …, with a reserve of r machines in places
// of their own.
func custodyOf(t *testing.T, threshold, n, r int) *Custody {
	t.Helper()
	c := &Custody{Threshold: threshold}
	for i := 1; i <= n; i++ {
		m := machine(t, fmt.Sprintf("c%d", i), fmt.Sprintf("site-%d", i))
		m.Index = uint32(i)
		c.Custodians = append(c.Custodians, m)
	}
	for i := 1; i <= r; i++ {
		c.Reserve = append(c.Reserve, machine(t, fmt.Sprintf("r%d", i), fmt.Sprintf("spare-%d", i)))
	}
	return c
}

// v3Policy is testPolicy with custodians in place of the one authority:
// two of three, and a reserve of two.
func v3Policy(t *testing.T, primarySentinel crypto.SuitePublicKey) Policy {
	t.Helper()
	p := testPolicy(primarySentinel)
	p.Custody = custodyOf(t, 2, 3, 2)
	return p
}

// A policy that names custodians is a v3 policy, the section under the
// operator's signature; one that does not is the v1 or the v2 it was, with
// no such field.
func TestPolicyV3NamesTheCustodians(t *testing.T) {
	opPub, op := operatorKey(t)
	pPub, _ := operatorKey(t)
	sPub, _ := operatorKey(t)
	aPub, _ := operatorKey(t)

	signed, err := Sign(v3Policy(t, pPub), op)
	must(t, err)
	if signed.Schema != SchemaV3 {
		t.Fatalf("schema %q", signed.Schema)
	}
	raw, err := json.Marshal(signed)
	must(t, err)
	got, err := Parse(raw, opPub, "operator-1")
	must(t, err)
	c := got.Custody
	if c == nil || c.Threshold != 2 || len(c.Custodians) != 3 || len(c.Reserve) != 2 {
		t.Fatalf("custody %+v", c)
	}
	for i, m := range c.Custodians {
		want := signed.Custody.Custodians[i]
		pub, err := m.EscrowKey()
		must(t, err)
		wantPub, err := want.EscrowKey()
		must(t, err)
		if m.Index != uint32(i+1) || !bytes.Equal(m.SigningKey().Bytes, want.SigningPublicKey) || m.SigningKey().Suite != crypto.SuiteEd25519 || !pub.Equal(wantPub) {
			t.Fatalf("custodian %d read as %+v", i+1, m)
		}
	}
	if c.Reserve[0].Index != 0 || c.Reserve[0].SigningKeyID != "r1" || c.Reserve[1].SigningKeyID != "r2" {
		t.Fatalf("the reserve read as %+v", c.Reserve)
	}
	if !bytes.Equal(got.Digest(), signed.Digest()) {
		t.Fatal("the digest of the policy as read is not the digest of the policy as signed")
	}

	// Anything else in the section is another policy: the signature is over it.
	for name, edit := range map[string]func(c *Custody){
		"a custodian's key ID":    func(c *Custody) { c.Custodians[1].SigningKeyID = "c9" },
		"a custodian's place":     func(c *Custody) { c.Custodians[1].Place = "site-9" },
		"a custodian's endpoint":  func(c *Custody) { c.Custodians[2].Endpoint = "https://elsewhere.example" },
		"a custodian's escrow":    func(c *Custody) { c.Custodians[0].EscrowPublicKeyPEM = machine(t, "x", "y").EscrowPublicKeyPEM },
		"the order of the spares": func(c *Custody) { c.Reserve[0], c.Reserve[1] = c.Reserve[1], c.Reserve[0] },
		"a spare fewer":           func(c *Custody) { c.Reserve = c.Reserve[:1] },
	} {
		edited := signed
		section := *signed.Custody
		section.Custodians = append([]Custodian{}, signed.Custody.Custodians...)
		section.Reserve = append([]Custodian{}, signed.Custody.Reserve...)
		edit(&section)
		edited.Custody = &section
		rawEdited, err := json.Marshal(edited)
		must(t, err)
		if _, err := Parse(rawEdited, opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("with %s edited: %v", name, err)
		}
	}

	// The threshold is under the signature too: four of five read as three
	// of five is another policy. (Both are above half: a threshold that is
	// not is refused before the signature is looked at.)
	wide := testPolicy(pPub)
	wide.Custody = custodyOf(t, 4, 5, 2)
	signedWide, err := Sign(wide, op)
	must(t, err)
	lowered := signedWide
	section := *signedWide.Custody
	section.Threshold = 3
	lowered.Custody = &section
	rawLowered, err := json.Marshal(lowered)
	must(t, err)
	if _, err := Parse(rawLowered, opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("with the threshold lowered: %v", err)
	}

	// Custodians and the standby's own sentinel in one policy: still v3.
	both := v2Policy(pPub, sPub, aPub)
	both.Custody = custodyOf(t, 2, 3, 0)
	signedBoth, err := Sign(both, op)
	must(t, err)
	if _, _, ok := signedBoth.StandbySentinel(); signedBoth.Schema != SchemaV3 || !ok {
		t.Fatalf("custodians and a standby sentinel: schema %q, sentinel %v", signedBoth.Schema, ok)
	}

	// On hardware a custodian is pinned by its measurements alone, and a
	// set may be of several families.
	hw := v3Policy(t, pPub)
	onHardware(&hw.Custody.Custodians[0], tee.ProviderGCPSEVSNP)
	onHardware(&hw.Custody.Custodians[1], tee.ProviderGCPTDX)
	onHardware(&hw.Custody.Custodians[2], tee.ProviderAzureSEVSNP)
	if _, err := Sign(hw, op); err != nil {
		t.Fatalf("custodians of three hardware families: %v", err)
	}

	// Without the section the policy is what it was, and has no such field.
	for _, plain := range []Policy{testPolicy(pPub), v2Policy(pPub, sPub, aPub)} {
		s, err := Sign(plain, op)
		must(t, err)
		rawPlain, err := json.Marshal(s)
		must(t, err)
		if s.Schema == SchemaV3 || s.Custody != nil || bytes.Contains(rawPlain, []byte(`"custody"`)) {
			t.Fatalf("a policy without custodians: schema %q, %s", s.Schema, rawPlain)
		}
	}
}

// The threshold is above half the custodians (ADR 0042, decision 7). Two
// sets of custodians that can each give a key then share a custodian, so
// no two of them can decide apart — one moving the genome to the standby
// while another goes on with the primary, each with custodians enough for
// its chain. Two sets of k among n share a member exactly when 2k > n.
func TestPolicyV3_TheThresholdIsAboveHalf(t *testing.T) {
	_, op := operatorKey(t)
	pPub, _ := operatorKey(t)
	for _, tc := range []struct {
		k, n  int
		holds bool
	}{
		{2, 2, true}, {2, 3, true}, {3, 3, true}, {3, 4, true}, {3, 5, true}, {4, 5, true}, {4, 6, true}, {4, 7, true},
		{2, 4, false}, {2, 5, false}, {3, 6, false}, {3, 7, false}, {2, 9, false},
	} {
		p := testPolicy(pPub)
		p.Custody = custodyOf(t, tc.k, tc.n, 0)
		_, err := Sign(p, op)
		switch {
		case tc.holds && err != nil:
			t.Errorf("%d of %d: %v", tc.k, tc.n, err)
		case !tc.holds && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("custody of %d of %d: the threshold is more than half the custodians", tc.k, tc.n)) ||
			!strings.Contains(err.Error(), fmt.Sprintf("at least %d of %d", tc.n/2+1, tc.n))):
			t.Errorf("%d of %d, where two sets of %d share no custodian: %v", tc.k, tc.n, tc.k, err)
		}
	}
}

// The section is refused by name, when the policy is signed and when it is
// read — there before the signature is looked at.
func TestPolicyV3Validation(t *testing.T) {
	opPub, op := operatorKey(t)
	pPub, _ := operatorKey(t)
	sPub, _ := operatorKey(t)
	aPub, _ := operatorKey(t)
	other := machine(t, "other", "elsewhere")
	short := other.SigningPublicKey[:31]
	privatePEM := func() string {
		k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		must(t, err)
		return string(escrow.PrivatePEM(k))
	}()

	for name, tc := range map[string]struct {
		mutate func(*Policy)
		want   string
	}{
		"v1 with the section": {func(p *Policy) { p.Schema = Schema }, "custody needs schema"},
		"v2 with the section": {func(p *Policy) {
			p.Schema, p.Standby.Sentinel = SchemaV2, v2Policy(pPub, sPub, aPub).Standby.Sentinel
		}, "custody needs schema"},
		"v3 without the section": {func(p *Policy) { p.Schema, p.Custody = SchemaV3, nil }, "names the custodians in custody"},

		"a threshold of one":        {func(p *Policy) { p.Custody.Threshold = 1 }, "custody of 1 of 3: the threshold is at least 2"},
		"a threshold above the set": {func(p *Policy) { p.Custody.Threshold = 4 }, "custody of 4 of 3"},
		"no custodians":             {func(p *Policy) { p.Custody.Custodians = nil }, "custody of 2 of 0"},
		"a reserve for as many custodians as the threshold": {func(p *Policy) { p.Custody.Custodians = p.Custody.Custodians[:2] }, "a reserve is of no use to 2 of 2 custodians: with one lost, fewer than 2 remain to deal its replacement a share"},
		"a reserve without end": {func(p *Policy) {
			for len(p.Custody.Reserve) <= 255 {
				p.Custody.Reserve = append(p.Custody.Reserve, p.Custody.Reserve[0])
			}
		}, "a reserve of 256 machines; at most 255"},
		"a custodian out of its index":   {func(p *Policy) { p.Custody.Custodians[1].Index = 3 }, "custodian 2 names the index 3; the custodians are named in the order of their indices from 1"},
		"a custodian without an index":   {func(p *Policy) { p.Custody.Custodians[0].Index = 0 }, "custodian 1 names the index 0"},
		"a spare with an index":          {func(p *Policy) { p.Custody.Reserve[0].Index = 4 }, "reserve machine 1 names the index 4; a machine of the reserve has none until it takes a place"},
		"no signing key ID":              {func(p *Policy) { p.Custody.Custodians[0].SigningKeyID = "" }, "custodian 1: signing_key_id required"},
		"a short signing key":            {func(p *Policy) { p.Custody.Custodians[2].SigningPublicKey = short }, "custodian 3: signing_public_key must be 32 bytes for ed25519"},
		"an unknown signing suite":       {func(p *Policy) { p.Custody.Custodians[0].SigningAlg = "rot13" }, "custodian 1: signing_alg"},
		"an escrow key that is no PEM":   {func(p *Policy) { p.Custody.Custodians[1].EscrowPublicKeyPEM = "c2's key" }, "custodian 2: escrow_public_key_pem"},
		"a private key as an escrow key": {func(p *Policy) { p.Custody.Custodians[1].EscrowPublicKeyPEM = privatePEM }, "custodian 2: escrow_public_key_pem"},
		"an unknown TEE":                 {func(p *Policy) { p.Custody.Custodians[1].Kind = "abacus" }, "custodian 2 kind"},
		"no measurement":                 {func(p *Policy) { p.Custody.Custodians[0].Measurements = nil }, "a pinned custodian 1 needs at least one measurement"},
		"upper-case hex": {func(p *Policy) {
			p.Custody.Reserve[1].Measurements = []string{strings.ToUpper(p.Custody.Reserve[1].Measurements[0])}
		}, "reserve machine 2 measurement"},
		"simulated, no attestation key": {func(p *Policy) { p.Custody.Custodians[0].AttestorPublicKey = nil }, "a simulated custodian 1 is pinned by its attestation key"},
		"hardware, an attestation key": {func(p *Policy) {
			m := &p.Custody.Custodians[0]
			m.Kind, m.Measurements = string(tee.ProviderGCPSEVSNP), []string{strings.Repeat("ab", 48)}
		}, "custodian 1 has no attestation key to pin"},
		"a family that cannot seal": {func(p *Policy) { onHardware(&p.Custody.Custodians[2], tee.ProviderAzureSGX) }, "custodian 3 cannot keep its keys"},
		"plain http":                {func(p *Policy) { p.Custody.Custodians[2].Endpoint = "http://c3.example" }, `custodian 3 endpoint "http://c3.example": https required`},
		"an endpoint that is none":  {func(p *Policy) { p.Custody.Reserve[0].Endpoint = "/v1" }, "reserve machine 1 endpoint"},
		"no place":                  {func(p *Policy) { p.Custody.Custodians[0].Place = "" }, `custodian 1: place "": a place is named in lower-case`},
		"a place in capitals":       {func(p *Policy) { p.Custody.Custodians[0].Place = "Site-1" }, `custodian 1: place "Site-1"`},
		"a place with a space":      {func(p *Policy) { p.Custody.Reserve[1].Place = "spare 2" }, `reserve machine 2: place "spare 2"`},

		"one signing key ID twice": {func(p *Policy) { p.Custody.Custodians[1].SigningKeyID = "c1" }, "custodian 2 has the signing key ID of custodian 1; every machine has its own"},
		"one signing key twice": {func(p *Policy) {
			p.Custody.Custodians[2].SigningPublicKey = p.Custody.Custodians[0].SigningPublicKey
		}, "custodian 3 has the signing key of custodian 1"},
		"the primary sentinel's key": {func(p *Policy) { p.Custody.Custodians[0].SigningPublicKey = pPub.Bytes }, "custodian 1 has the signing key of the primary's sentinel"},
		"one escrow key twice": {func(p *Policy) {
			p.Custody.Custodians[1].EscrowPublicKeyPEM = p.Custody.Custodians[0].EscrowPublicKeyPEM
		}, "custodian 2 has the escrow key of custodian 1"},
		"one endpoint twice, written two ways": {func(p *Policy) { p.Custody.Custodians[1].Endpoint = "https://C1.EXAMPLE:8443/release" }, "custodian 2 has the endpoint of custodian 1"},
		"the standby's endpoint":               {func(p *Policy) { p.Custody.Custodians[0].Endpoint = "https://standby.example:8443/" }, "custodian 1 has the endpoint of the standby"},
		"one endpoint twice, the port written and not": {func(p *Policy) {
			p.Custody.Custodians[0].Endpoint, p.Custody.Custodians[2].Endpoint = "https://c.example", "https://c.example:443"
		}, "custodian 3 has the endpoint of custodian 1"},
		"one loopback endpoint twice": {func(p *Policy) {
			p.Custody.Custodians[0].Endpoint, p.Custody.Reserve[0].Endpoint = "http://127.0.0.1", "http://127.0.0.1:80/x"
		}, "reserve machine 1 has the endpoint of custodian 1"},
		"a spare with a custodian's key": {func(p *Policy) {
			p.Custody.Reserve[0].SigningPublicKey = p.Custody.Custodians[1].SigningPublicKey
		}, "reserve machine 1 has the signing key of custodian 2"},
		"a spare with a custodian's escrow key": {func(p *Policy) {
			p.Custody.Reserve[1].EscrowPublicKeyPEM = p.Custody.Custodians[2].EscrowPublicKeyPEM
		}, "reserve machine 2 has the escrow key of custodian 3"},
		"two spares at one address": {func(p *Policy) { p.Custody.Reserve[1].Endpoint = p.Custody.Reserve[0].Endpoint }, "reserve machine 2 has the endpoint of reserve machine 1"},

		"two custodians in one place":    {func(p *Policy) { p.Custody.Custodians[2].Place = "site-1" }, `2 of the custodians and their reserve stand in the place "site-1": as many as the threshold of 2`},
		"a spare in a custodian's place": {func(p *Policy) { p.Custody.Reserve[1].Place = "site-2" }, `2 of the custodians and their reserve stand in the place "site-2"`},
		"two spares in one place":        {func(p *Policy) { p.Custody.Reserve[1].Place = "spare-1" }, `stand in the place "spare-1"`},
		"two custodians on EC2 under a VLEK": {func(p *Policy) {
			onHardware(&p.Custody.Custodians[0], tee.ProviderAWSSEVSNP)
			onHardware(&p.Custody.Custodians[2], tee.ProviderAWSSEVSNP)
		}, "2 of the custodians and their reserve are aws-sev-snp, whose sealed keys open on any machine of the same measurement: fewer than the threshold of 2 may be"},
		"a custodian on EC2 and a spare in a Nitro enclave": {func(p *Policy) {
			onHardware(&p.Custody.Custodians[1], tee.ProviderAWSSEVSNP)
			onHardware(&p.Custody.Reserve[0], tee.ProviderAWSNitro)
		}, "2 of the custodians and their reserve are aws-nitro or aws-sev-snp"},
	} {
		p := v3Policy(t, pPub)
		tc.mutate(&p)
		if _, err := Sign(p, op); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s, signing: %v, want %q", name, err, tc.want)
		}

		signed, err := Sign(v3Policy(t, pPub), op)
		must(t, err)
		tc.mutate(&signed)
		raw, err := json.Marshal(signed)
		must(t, err)
		if _, err := Parse(raw, opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "does not verify") {
			t.Errorf("%s, reading: %v, want %q", name, err, tc.want)
		}
	}

	// The standby's own sentinel is not a custodian either.
	both := v2Policy(pPub, sPub, aPub)
	both.Custody = custodyOf(t, 2, 3, 0)
	both.Custody.Custodians[1].SigningPublicKey = sPub.Bytes
	if _, err := Sign(both, op); err == nil || !strings.Contains(err.Error(), "custodian 2 has the signing key of the standby's sentinel") {
		t.Errorf("the standby sentinel's key as a custodian's: %v", err)
	}
}

// The two rules count, and the count is against the threshold: what a
// larger threshold leaves room for is allowed, and one machine whose
// sealed keys open elsewhere is allowed beside two whose keys do not.
func TestPolicyV3WhatTheRulesAllow(t *testing.T) {
	_, op := operatorKey(t)
	pPub, _ := operatorKey(t)

	one := v3Policy(t, pPub)
	onHardware(&one.Custody.Custodians[2], tee.ProviderAWSSEVSNP)
	if _, err := Sign(one, op); err != nil {
		t.Errorf("one custodian of three on EC2 under a VLEK, at two of three: %v", err)
	}

	p := testPolicy(pPub)
	p.Custody = custodyOf(t, 3, 5, 2)
	p.Custody.Custodians[1].Place = "site-1" // two of five in one place, at three of five
	onHardware(&p.Custody.Custodians[3], tee.ProviderAWSSEVSNP)
	onHardware(&p.Custody.Reserve[0], tee.ProviderAWSNitro) // two whose keys open elsewhere
	if _, err := Sign(p, op); err != nil {
		t.Errorf("three of five with two in one place and two of fleet families: %v", err)
	}
	p.Custody.Reserve[1].Place = "site-1" // a third in that place
	if _, err := Sign(p, op); err == nil || !strings.Contains(err.Error(), `3 of the custodians and their reserve stand in the place "site-1"`) {
		t.Errorf("three in one place at three of five: %v", err)
	}

	// The fewest and the most a custody can be.
	p = testPolicy(pPub)
	p.Custody = custodyOf(t, 2, 2, 0)
	if _, err := Sign(p, op); err != nil {
		t.Errorf("two of two: %v", err)
	}
}

// A policy that names custodians is not carried out by one release
// authority with an escrow key, and says so (the release authority that
// is none of them is refused when it is wired: custodian_test.go).
func TestOneAuthorityIsNotACustodyPolicysAuthority(t *testing.T) {
	pPub, _ := operatorKey(t)
	p := testPolicy(pPub)
	if err := p.OneAuthority(); err != nil {
		t.Fatalf("a policy of one authority: %v", err)
	}
	p.Custody = custodyOf(t, 2, 3, 1)
	if err := p.OneAuthority(); err == nil || !strings.Contains(err.Error(), "names custodians, 2 of 3 (ADR 0042): it is carried out by them") {
		t.Fatalf("a custody policy: %v", err)
	}
}

// The policy on record that names a standby's sentinel was signed before
// v3 existed. Read by this build it is still the policy its failover was
// recorded under: it hashes to the digest in the run's report (C62).
func TestRecordedV2PolicyIsReadAsItWas(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "scripts", "hardware-test", "closed-turn", "evidence", "20261118T014101Z", "authority")
	raw, err := os.ReadFile(filepath.Join(dir, "failover-policy.json"))
	must(t, err)
	p, err := decode(raw)
	must(t, err)
	report, err := os.ReadFile(filepath.Join(dir, "report.json"))
	must(t, err)
	var recorded struct {
		PolicySHA256 string `json:"policy_sha256"`
	}
	must(t, json.Unmarshal(report, &recorded))
	if got := hex.EncodeToString(p.Digest()); recorded.PolicySHA256 == "" || got != recorded.PolicySHA256 {
		t.Errorf("this build reads the policy as %s; its failover was recorded under %q", got, recorded.PolicySHA256)
	}
	if _, _, ok := p.StandbySentinel(); !ok || p.Schema != SchemaV2 || p.Custody != nil {
		t.Errorf("schema %q, standby sentinel %v, custody %v", p.Schema, ok, p.Custody)
	}
}
