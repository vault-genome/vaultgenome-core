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
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// chipA and chipB stand for the CHIP_IDs of two chips, as `identity` prints
// them: sixty-four bytes of lower-case hex.
var chipA, chipB = strings.Repeat("a1", 64), strings.Repeat("b2", 64)

// fleetServer is a server of a fleet as a policy names it: a simulated TEE
// at an address and in a place of its own, with a sentinel key made for it.
func fleetServer(t *testing.T, index uint32, name, place string) FleetServer {
	t.Helper()
	sentinelKey, _ := operatorKey(t)
	attestor, _ := operatorKey(t)
	measurement := []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
	return FleetServer{
		Index:        index,
		Label:        name,
		Place:        place,
		Kind:         string(tee.ProviderSimulated),
		Endpoint:     "https://" + name + ".example:8443",
		Measurements: measurement,
		Sentinel: FleetSentinel{
			PublicKey:         sentinelKey.Bytes,
			Measurements:      measurement,
			AttestorPublicKey: attestor.Bytes,
		},
	}
}

// serverOnHardware makes s a server of a hardware family, pinned as that
// family lets a server be pinned: by its chip where the report names one,
// by the provider where it names none.
func serverOnHardware(s *FleetServer, kind tee.Provider, chip string) {
	measurement := []string{strings.Repeat("ab", 48)}
	s.Kind, s.Measurements = string(kind), measurement
	s.Sentinel.Measurements, s.Sentinel.AttestorPublicKey = measurement, nil
	if kind == tee.ProviderAWSSEVSNP {
		s.Pin = FleetPin{CSPIDs: []string{"CN=cc-us-east-2.amazonaws.com"}}
		return
	}
	s.Pin = FleetPin{ChipID: chip}
}

// v5Policy is a policy with a fleet of three servers in three places, the
// ring starting on the first, under custodians: two of three, and a reserve
// of two.
func v5Policy(t *testing.T) Policy {
	t.Helper()
	return Policy{
		Serial:   7,
		IssuedAt: t0,
		NotAfter: t0.Add(30 * 24 * time.Hour),
		Fleet: &Fleet{
			Servers: []FleetServer{
				fleetServer(t, 1, "a", "cloud-1"),
				fleetServer(t, 2, "b", "cloud-2"),
				fleetServer(t, 3, "c", "cloud-3"),
			},
			Primary: 1,
		},
		Custody:      custodyOf(t, 2, 3, 2),
		Triggers:     Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 30},
		RequireGate:  "EQUIVALENT",
		SigningKeyID: "operator-1",
	}
}

// The four policies of testdata were signed by the code as it stood before
// a policy could name a fleet, one of every schema before the fifth. They
// verify as they did and read as they did: a policy without a fleet is the
// policy it was, to the byte. They were signed on the certified module with
// enforcement on, so that the escrow keys of their custodians are keys
// every mode of the tests reads.
func TestPoliciesSignedBeforeTheFleetReadAsTheyDid(t *testing.T) {
	opBytes, err := hex.DecodeString("90938579ab2db6665e5636c1840324ab9876c94a6b53cc9ff5f45a42bf43bca0")
	must(t, err)
	op := crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: opBytes}
	for _, c := range []struct{ file, schema, digest string }{
		{"policy-v1.json", Schema, "019d21e23f0f0cb91da0bd7ab2a889c76f39ee617189b6d882d4e93ab32f0a15"},
		{"policy-v2.json", SchemaV2, "58813cbe0250a26d55f984ebd57db42a008a5c7acd97a3eef56642c1d29bd3c4"},
		{"policy-v3.json", SchemaV3, "8da2e616f367892e66392766533a752daba0e6a13388e3489d63f1c0bcf299ea"},
		{"policy-v4.json", SchemaV4, "b1c4985e74e7263e635ac1b081e2eb6016ffa8e70813aff075d8d951bf96ea5a"},
	} {
		raw, err := os.ReadFile(filepath.Join("testdata", c.file))
		must(t, err)
		p, err := Parse(raw, op, "operator-1")
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if p.Schema != c.schema || hex.EncodeToString(p.Digest()) != c.digest {
			t.Errorf("%s: schema %q, digest %x", c.file, p.Schema, p.Digest())
		}
		if again := append(mustJSON(t, p), '\n'); !bytes.Equal(again, raw) {
			t.Errorf("%s: written again it is\n%s", c.file, again)
		}
		if p.NamesFleet() || p.OneStandby() != nil {
			t.Errorf("%s: read as a policy with a fleet", c.file)
		}
	}
}

// A policy that names a fleet is a v5 policy: the fleet stands where the
// one standby stood, each server with a sentinel key of its own, and the
// policy names no sentinel beside them. All of it is under the operator's
// signature.
func TestPolicyV5NamesAFleet(t *testing.T) {
	opPub, op := operatorKey(t)
	signed, err := Sign(v5Policy(t), op)
	must(t, err)
	if signed.Schema != SchemaV5 || !signed.NamesFleet() {
		t.Fatalf("schema %q, names a fleet %v", signed.Schema, signed.NamesFleet())
	}
	raw := mustJSON(t, signed)
	for _, name := range []string{`"standby"`, `"sentinel_public_key"`, `"sentinel_alg"`, `"sentinel_arming"`, `"primary":{`} {
		if bytes.Contains(raw, []byte(name)) {
			t.Errorf("a policy with a fleet carries %s: %s", name, raw)
		}
	}
	got, err := Parse(raw, opPub, "operator-1")
	must(t, err)
	f := got.Fleet
	if f == nil || len(f.Servers) != 3 || f.Primary != 1 {
		t.Fatalf("the fleet read as %+v", f)
	}
	for i, s := range f.Servers {
		want := signed.Fleet.Servers[i]
		key, id := s.SentinelKey()
		if s.Index != uint32(i+1) || s.Label != want.Label || s.Place != want.Place || s.Endpoint != want.Endpoint ||
			!bytes.Equal(key.Bytes, want.Sentinel.PublicKey) || key.Suite != crypto.SuiteEd25519 || !strings.HasPrefix(id, "sentinel-") {
			t.Fatalf("server %d read as %+v", i+1, s)
		}
	}
	if start, ok := got.FleetServer(got.Fleet.Primary); !ok || start.Label != "a" {
		t.Fatalf("the ring starts on %+v", start)
	}
	if _, ok := got.FleetServer(4); ok {
		t.Fatal("a fleet of three has a fourth server")
	}
	if !bytes.Equal(got.Digest(), signed.Digest()) {
		t.Fatal("the digest of the policy as read is not the digest of the policy as signed")
	}
	// What carries out a policy with one standby does not carry out this one.
	if err := got.OneStandby(); err == nil || !strings.Contains(err.Error(), "fleet") {
		t.Fatalf("a policy with a fleet passes for one with a standby: %v", err)
	}
	if got.Allows(tee.ProviderSimulated, bytes.Repeat([]byte{0x5a}, 32)) {
		t.Fatal("a policy with a fleet lets a key go to a standby it does not name")
	}

	// Anything else in the fleet is another policy: the signature is over it.
	for name, edit := range map[string]func(f *Fleet){
		"a server's endpoint":   func(f *Fleet) { f.Servers[1].Endpoint = "https://elsewhere.example" },
		"a server's place":      func(f *Fleet) { f.Servers[1].Place = "cloud-9" },
		"a server's label":      func(f *Fleet) { f.Servers[2].Label = "z" },
		"a server's sentinel":   func(f *Fleet) { f.Servers[0].Sentinel.PublicKey = fleetServer(t, 1, "x", "y").Sentinel.PublicKey },
		"where the ring starts": func(f *Fleet) { f.Primary = 2 },
		"the rule's lease":      func(f *Fleet) { f.Rule.LeaseSeconds = 10 },
		"the rule's weights":    func(f *Fleet) { f.Rule.Weights = &Weights{Copy: 70, Answer: 10, Headroom: 10, Processor: 10} },
	} {
		edited := signed
		fleet := *signed.Fleet
		fleet.Servers = append([]FleetServer{}, signed.Fleet.Servers...)
		edit(&fleet)
		edited.Fleet = &fleet
		if _, err := Parse(mustJSON(t, edited), opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("%s edited: %v", name, err)
		}
	}
}

// What the rule does not say it says by default, and a policy that does not
// say is no longer for it.
func TestPolicyV5RuleSaidOrNot(t *testing.T) {
	_, op := operatorKey(t)
	signed, err := Sign(v5Policy(t), op)
	must(t, err)
	r := signed.Fleet.Rule
	if r.Fresh() != 60*time.Second || r.Lag() != 120*time.Second || r.Lease() != 20*time.Second || r.Answer() != 5*time.Second {
		t.Fatalf("a rule that does not say: fresh %s, lag %s, lease %s, answer %s", r.Fresh(), r.Lag(), r.Lease(), r.Answer())
	}
	if w := r.Weight(); w != (Weights{Copy: 40, Answer: 20, Headroom: 20, Processor: 20}) {
		t.Fatalf("a rule that does not say weighs %+v", w)
	}
	if raw := mustJSON(t, signed); bytes.Contains(raw, []byte("fresh_seconds")) || bytes.Contains(raw, []byte("answer_seconds")) || bytes.Contains(raw, []byte("weights")) || bytes.Contains(raw, []byte("resources")) {
		t.Fatalf("a rule that does not say is written with what it did not say: %s", raw)
	}

	said := v5Policy(t)
	said.Triggers.HeartbeatTimeoutSeconds = 90
	said.Fleet.Rule = Rule{
		FreshSeconds: 30, LagSeconds: 45, LeaseSeconds: 60, AnswerSeconds: 30,
		Resources: &Resources{MinProcessors: 8, MinMemoryBytes: 32 << 30, MinBundleRoomBytes: 100 << 30, MinAccelerators: 1},
		Weights:   &Weights{Copy: 25, Answer: 25, Headroom: 25, Processor: 25},
	}
	signed, err = Sign(said, op)
	must(t, err)
	r = signed.Fleet.Rule
	if r.Fresh() != 30*time.Second || r.Lag() != 45*time.Second || r.Lease() != time.Minute || r.Answer() != 30*time.Second || r.Weight().Copy != 25 || r.Resources.MinProcessors != 8 {
		t.Fatalf("a rule that says reads %+v", r)
	}
}

// A fleet is held to what it must be, and a policy to its schema: the fleet
// stands in a v5 policy and nowhere else, and beside it stand custodians
// and no standby.
func TestPolicyV5Validation(t *testing.T) {
	_, op := operatorKey(t)
	other, _ := operatorKey(t)
	for name, c := range map[string]struct {
		mutate func(p *Policy)
		says   string
	}{
		"two servers": {func(p *Policy) { p.Fleet.Servers = p.Fleet.Servers[:2] }, "at least 3"},
		"too many servers": {func(p *Policy) {
			for i := len(p.Fleet.Servers) + 1; i <= 256; i++ {
				p.Fleet.Servers = append(p.Fleet.Servers, fleetServer(t, uint32(i), fmt.Sprintf("s%d", i), fmt.Sprintf("cloud-%d", i)))
			}
		}, "at most 255"},
		"an index out of order":    {func(p *Policy) { p.Fleet.Servers[1].Index = 3 }, "order of their indices"},
		"no label":                 {func(p *Policy) { p.Fleet.Servers[0].Label = "" }, "label"},
		"a label of many lines":    {func(p *Policy) { p.Fleet.Servers[0].Label = "a\nb" }, "label"},
		"a place in capitals":      {func(p *Policy) { p.Fleet.Servers[0].Place = "Cloud-1" }, "place"},
		"an unknown kind":          {func(p *Policy) { p.Fleet.Servers[0].Kind = "quantum" }, "kind"},
		"a family with no pin":     {func(p *Policy) { serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPTDX, chipA) }, "does not say what pins"},
		"plain http":               {func(p *Policy) { p.Fleet.Servers[0].Endpoint = "http://a.example" }, "https required"},
		"two servers at one place": {func(p *Policy) { p.Fleet.Servers[1].Endpoint = "https://A.example:8443/" }, "endpoint"},
		"a custodian's endpoint":   {func(p *Policy) { p.Fleet.Servers[1].Endpoint = p.Custody.Custodians[0].Endpoint }, "endpoint"},
		"a spare's endpoint":       {func(p *Policy) { p.Fleet.Servers[1].Endpoint = p.Custody.Reserve[1].Endpoint }, "endpoint"},
		"no measurement":           {func(p *Policy) { p.Fleet.Servers[0].Measurements = nil }, "measurement"},
		"upper-case hex": {func(p *Policy) {
			p.Fleet.Servers[0].Measurements = []string{strings.ToUpper(p.Fleet.Servers[0].Measurements[0])}
		}, "lower-case hex"},
		"a short sentinel key": {func(p *Policy) { p.Fleet.Servers[0].Sentinel.PublicKey = other.Bytes[:31] }, "public_key"},
		"two servers, one sentinel key": {func(p *Policy) {
			p.Fleet.Servers[1].Sentinel.PublicKey = p.Fleet.Servers[0].Sentinel.PublicKey
		}, "sentinel key"},
		"a custodian's signing key": {func(p *Policy) {
			p.Fleet.Servers[1].Sentinel.PublicKey = p.Custody.Custodians[2].SigningPublicKey
		}, "the signing key of fleet server 2's sentinel"},
		"a sentinel pinned to nothing":  {func(p *Policy) { p.Fleet.Servers[0].Sentinel.Measurements = nil }, "measurement"},
		"a simulated sentinel unpinned": {func(p *Policy) { p.Fleet.Servers[0].Sentinel.AttestorPublicKey = nil }, "attestation key"},
		"an arming that is no digest":   {func(p *Policy) { p.Fleet.Servers[0].Sentinel.Arming = "armed" }, "arming"},
		"a chip named for a simulated server": {func(p *Policy) {
			p.Fleet.Servers[0].Pin.ChipID = chipA
		}, "pin"},
		"a hardware server with no chip": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, "")
		}, "chip_id"},
		"a chip id that is not one": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, "abcd")
		}, "chip_id"},
		"two servers on one chip": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, chipA)
			serverOnHardware(&p.Fleet.Servers[1], tee.ProviderAzureSEVSNP, chipA)
		}, "chip"},
		"a chip named on EC2": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderAWSSEVSNP, "")
			p.Fleet.Servers[0].Pin.ChipID = chipA
		}, "names no chip"},
		"no provider named on EC2": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderAWSSEVSNP, "")
			p.Fleet.Servers[0].Pin.CSPIDs = nil
		}, "csp_ids"},
		"a provider named twice on EC2": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderAWSSEVSNP, "")
			p.Fleet.Servers[0].Pin.CSPIDs = []string{"CN=cc-us-east-2.amazonaws.com", "CN=cc-us-east-2.amazonaws.com"}
		}, "csp_ids"},
		"a provider of two lines on EC2": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderAWSSEVSNP, "")
			p.Fleet.Servers[0].Pin.CSPIDs = []string{"CN=cc-us-east-2\n.amazonaws.com"}
		}, "csp_ids"},
		"a provider named where a chip is": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, chipA)
			p.Fleet.Servers[0].Pin.CSPIDs = []string{"CN=cc-us-east-2.amazonaws.com"}
		}, "csp_ids"},
		"a floor that names nothing": {func(p *Policy) {
			serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, chipA)
			p.Fleet.Servers[0].Pin.TCBFloor = &tee.SEVTCBFloor{}
		}, "tcb_floor"},
		"the ring starts nowhere":      {func(p *Policy) { p.Fleet.Primary = 0 }, "primary"},
		"the ring starts past the end": {func(p *Policy) { p.Fleet.Primary = 4 }, "primary"},
		"one place": {func(p *Policy) {
			for i := range p.Fleet.Servers {
				p.Fleet.Servers[i].Place = "cloud-1"
			}
		}, "two places"},
		"a statement fresh for two days": {func(p *Policy) { p.Fleet.Rule.FreshSeconds = 2 * 24 * 3600 }, "fresh_seconds"},
		"a weight past a hundred": {func(p *Policy) {
			p.Fleet.Rule.Weights = &Weights{Copy: 101, Answer: 0, Headroom: 0, Processor: 0}
		}, "a weight is 0 to 100"},
		"a negative lease":                                     {func(p *Policy) { p.Fleet.Rule.LeaseSeconds = -1 }, "lease_seconds"},
		"a negative lag":                                       {func(p *Policy) { p.Fleet.Rule.LagSeconds = -1 }, "lag_seconds"},
		"a negative freshness":                                 {func(p *Policy) { p.Fleet.Rule.FreshSeconds = -1 }, "fresh_seconds"},
		"a negative wait for an answer":                        {func(p *Policy) { p.Fleet.Rule.AnswerSeconds = -1 }, "fleet.rule.answer_seconds -1: 1 second to 24h0m0s (5s when the policy does not say)"},
		"an answer awaited for two days":                       {func(p *Policy) { p.Fleet.Rule.AnswerSeconds, p.Fleet.Rule.FreshSeconds = 2*24*3600, 24*3600 }, "fleet.rule.answer_seconds 172800: 1 second to 24h0m0s"},
		"an answer awaited longer than a statement may be old": {func(p *Policy) { p.Fleet.Rule.AnswerSeconds = 61 }, "fleet.rule.answer_seconds 61 with fresh_seconds 60: a custodian waits for a server's statement no longer than a statement may be old"},
		"a statement that may be younger than the wait for it": {func(p *Policy) { p.Fleet.Rule.FreshSeconds = 4 }, "fleet.rule.answer_seconds 5 with fresh_seconds 4"},
		"a lease as long as the silence":                       {func(p *Policy) { p.Fleet.Rule.LeaseSeconds = 30 }, "shorter than the heartbeat timeout"},
		"a lease within the margin":                            {func(p *Policy) { p.Fleet.Rule.LeaseSeconds = 21 }, "shorter than the heartbeat timeout"},
		"no heartbeat timeout":                                 {func(p *Policy) { p.Triggers.HeartbeatTimeoutSeconds = 0 }, "heartbeat_timeout_seconds"},
		"weights that are not a hundred": {func(p *Policy) {
			p.Fleet.Rule.Weights = &Weights{Copy: 40, Answer: 20, Headroom: 20, Processor: 10}
		}, "add to 100"},
		"a negative weight": {func(p *Policy) {
			p.Fleet.Rule.Weights = &Weights{Copy: 100, Answer: 10, Headroom: -10, Processor: 0}
		}, "a weight is 0 to 100"},
		"negative resources":   {func(p *Policy) { p.Fleet.Rule.Resources = &Resources{MinProcessors: -1} }, "resources"},
		"resources of nothing": {func(p *Policy) { p.Fleet.Rule.Resources = &Resources{} }, "resources"},
		"no custodians":        {func(p *Policy) { p.Custody = nil }, "custodians"},
		"a standby beside the fleet": {func(p *Policy) {
			p.Standby = Standby{Kind: string(tee.ProviderSimulated), Endpoint: "https://standby.example:8443", Measurements: p.Fleet.Servers[0].Measurements}
		}, "standby"},
		"a sentinel beside the fleet":         {func(p *Policy) { p.SentinelPublicKey = other.Bytes }, "sentinel_public_key"},
		"a sentinel's suite beside the fleet": {func(p *Policy) { p.SentinelAlg = "ecdsa-p384-sha384" }, "sentinel_alg"},
		"an arming beside the fleet":          {func(p *Policy) { p.SentinelArming = armingA }, "each server's sentinel names its arming in the fleet"},
		"a primary beside the fleet": {func(p *Policy) {
			p.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: p.Fleet.Servers[0].Measurements, AttestorPublicKey: other.Bytes}
		}, "primary"},
		"v5 with no fleet": {func(p *Policy) { p.Schema, p.Fleet = SchemaV5, nil }, "fleet"},
		"a fleet under v4": {func(p *Policy) { p.Schema = SchemaV4 }, SchemaV5},
	} {
		p := v5Policy(t)
		c.mutate(&p)
		_, err := Sign(p, op)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v (want it to say %q)", name, err, c.says)
		}
	}

	// Every family the fleet takes, pinned as it lets a server be pinned, and
	// a floor under the firmware where the family has one.
	p := v5Policy(t)
	serverOnHardware(&p.Fleet.Servers[0], tee.ProviderGCPSEVSNP, chipA)
	p.Fleet.Servers[0].Pin.TCBFloor = &tee.SEVTCBFloor{SNP: 0x1b, Microcode: 0x48}
	serverOnHardware(&p.Fleet.Servers[1], tee.ProviderAzureSEVSNP, chipB)
	serverOnHardware(&p.Fleet.Servers[2], tee.ProviderAWSSEVSNP, "")
	signed, err := Sign(p, op)
	must(t, err)
	raw := mustJSON(t, signed)
	for _, want := range []string{`"chip_id":"` + chipA + `"`, `"csp_ids":["CN=cc-us-east-2.amazonaws.com"]`, `"tcb_floor":{"snp":27,"microcode":72}`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("the pins as written lack %s: %s", want, raw)
		}
	}
	// A policy with a fleet and nothing after it, and no field the code does
	// not know.
	if _, err := decode(append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"extra":1}`)...)); err == nil {
		t.Error("an unknown field accepted")
	}
	var tree map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &tree))
	if _, ok := tree["fleet"]; !ok {
		t.Error("the policy as written has no fleet")
	}
}
