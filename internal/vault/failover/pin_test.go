// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func simulatedAnchor(kind tee.Provider) *tee.VerifierSpec {
	if kind != tee.ProviderSimulated {
		return nil
	}
	return &tee.VerifierSpec{Provider: kind}
}

// A pinned TEE is verified with the anchors of whoever verifies and the
// measurements and the key the policy names, and with nothing else.
func TestPinnedVerifier(t *testing.T) {
	chip, err := tee.NewSimulated([]byte("custodian-image"), bytes.Repeat([]byte{0x31}, 32))
	must(t, err)
	other, err := tee.NewSimulated([]byte("another-image"), bytes.Repeat([]byte{0x31}, 32))
	must(t, err)
	measurements := []string{strings.Repeat("00", 32), hex.EncodeToString(chip.Measurement())}
	v, err := PinnedVerifier("custodian 1", "simulated", measurements, chip.PublicKey(), simulatedAnchor(tee.ProviderSimulated))
	must(t, err)
	nonce := tee.Nonce(bytes.Repeat([]byte("a word of a custodian "), 4))
	ev, err := chip.Quote(nonce)
	must(t, err)
	m, err := v.Verify(ev, nonce)
	must(t, err)
	if !m.Equal(chip.Measurement()) {
		t.Fatalf("verified measurement %x", m)
	}
	// The same key at a measurement the policy does not name.
	ev2, err := other.Quote(nonce)
	must(t, err)
	if _, err := v.Verify(ev2, nonce); err == nil {
		t.Fatal("a report at a measurement the policy does not pin verified")
	}
	if _, err := AnyVerifier(nil).Verify(ev, nonce); err == nil || !strings.Contains(err.Error(), "no verifier") {
		t.Fatalf("no verifier at all: %v", err)
	}

	// What a report claims, as a later reader reads it (tee.Claimer): the
	// measurement it names, pinned or not — whoever reads the claim holds it
	// to the pins —, under the attestor the policy pins. A verifier that
	// reads no claims is passed over, and one that refuses gives way to the
	// next.
	claimer := tee.ClaimerOf(v)
	if claimer == nil {
		t.Fatal("the pinned verifier of a simulated TEE reads no claims")
	}
	if c, err := claimer.Claimed(ev, nonce); err != nil || !c.Equal(chip.Measurement()) {
		t.Fatalf("claimed %x: %v", c, err)
	}
	if c, err := claimer.Claimed(ev2, nonce); err != nil || !c.Equal(other.Measurement()) {
		t.Fatalf("the same attestor at a measurement the policy does not pin: claimed %x: %v", c, err)
	}
	stranger, err := tee.NewSimulated([]byte("custodian-image"), bytes.Repeat([]byte{0x32}, 32))
	must(t, err)
	byStranger, err := stranger.Quote(nonce)
	must(t, err)
	if c, err := claimer.Claimed(byStranger, nonce); err == nil {
		t.Fatalf("a report of another attestor than the policy pins claimed %x", c)
	}
	past := AnyVerifier{unreachable{}, tee.NewSimulatedVerifier(stranger.PublicKey(), chip.Measurement()), tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())}
	if c, err := past.Claimed(ev, nonce); err != nil || !c.Equal(chip.Measurement()) {
		t.Fatalf("past a verifier that reads no claims and one that refuses: claimed %x: %v", c, err)
	}
	for name, a := range map[string]AnyVerifier{"no verifier": nil, "none that reads claims": {unreachable{}}} {
		if _, err := a.Claimed(ev, nonce); err == nil || !strings.Contains(err.Error(), "none of the verifiers reads what a report claims") {
			t.Fatalf("%s: %v", name, err)
		}
	}

	for name, tc := range map[string]struct {
		kind         string
		measurements []string
		attestor     []byte
		anchor       *tee.VerifierSpec
		want         string
	}{
		"no such kind":                              {"abacus", measurements, chip.PublicKey(), simulatedAnchor(tee.ProviderSimulated), "custodian 1 kind"},
		"nothing to verify with":                    {"simulated", measurements, chip.PublicKey(), nil, "nothing was given to verify a simulated report with"},
		"another kind's anchors":                    {"gcp-sev-snp", measurements, nil, simulatedAnchor(tee.ProviderSimulated), "nothing was given to verify a gcp-sev-snp report with"},
		"no measurement":                            {"simulated", nil, chip.PublicKey(), simulatedAnchor(tee.ProviderSimulated), "needs at least one measurement"},
		"a measurement not hex":                     {"simulated", []string{"zz"}, chip.PublicKey(), simulatedAnchor(tee.ProviderSimulated), "custodian 1 measurement"},
		"a hardware kind with a chain that is none": {"gcp-sev-snp", []string{strings.Repeat("ab", 48)}, nil, &tee.VerifierSpec{Provider: tee.ProviderGCPSEVSNP, GCPSEV: tee.GCPSEVVerifierConfig{AMDRootPEM: []byte("not a chain")}}, ""},
		"a kind this build pins none of":            {"gcp-tdx", []string{strings.Repeat("ab", 48)}, nil, &tee.VerifierSpec{Provider: tee.ProviderGCPTDX}, "no verifier this build can run for it"},
	} {
		_, err := PinnedVerifier("custodian 1", tc.kind, tc.measurements, tc.attestor, tc.anchor)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// A machine the policy pins may stand on any chip family whose verifier is
// held to the policy's measurements (tee.VerifierSpec.Pinned): the SEV-SNP
// families of three clouds. What each accepts and refuses is proven on its
// recorded reports in package tee; here, that the policy's pin reaches it.
func TestPinnedVerifier_TheChipFamiliesOfThreeClouds(t *testing.T) {
	read := func(parts ...string) []byte {
		b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "shared", "tee", "testdata"}, parts...)...))
		must(t, err)
		return b
	}
	milan := read("amd", "kds-Milan-cert_chain.pem")
	vlek := read("aws-sev-snp", "20261029T155800Z", "host-a", "kds", "vlek-Milan-cert_chain.pem")
	boot := [][]byte{bytes.Repeat([]byte{0x5a}, 32)}
	measurements := []string{strings.Repeat("ab", 48), strings.Repeat("cd", 48)}
	for kind, anchor := range map[string]*tee.VerifierSpec{
		"gcp-sev-snp":      {Provider: tee.ProviderGCPSEVSNP, GCPSEV: tee.GCPSEVVerifierConfig{AMDRootPEM: milan}},
		"gcp-sev-snp-vtpm": {Provider: tee.ProviderGCPSEVSNPVTPM, GCPSEVVTPM: tee.GCPSEVVTPMVerifierConfig{SEV: tee.GCPSEVVerifierConfig{AMDRootPEM: milan}, AcceptablePCRDigests: boot}},
		"aws-sev-snp":      {Provider: tee.ProviderAWSSEVSNP, AWSSEVSNP: tee.AWSSEVSNPVerifierConfig{SEV: tee.GCPSEVVerifierConfig{AMDRootPEM: vlek}}},
		"azure-sev-snp":    {Provider: tee.ProviderAzureSEVSNP, AzureSEVSNP: tee.AzureSEVSNPVerifierConfig{AMDRootPEM: milan, AcceptablePCRDigests: boot}},
	} {
		v, err := PinnedVerifier("custodian 2", kind, measurements, nil, anchor)
		if err != nil || v == nil {
			t.Errorf("a custodian pinned on %s: %v", kind, err)
		}
	}
	// What a family's verifier needs beside the measurement is still asked
	// of the entry: a family that measures the system in its vTPM names
	// the boot.
	for _, kind := range []string{"gcp-sev-snp-vtpm", "azure-sev-snp"} {
		provider, err := tee.ParseProvider(kind)
		must(t, err)
		bare := &tee.VerifierSpec{Provider: provider}
		bare.GCPSEVVTPM.SEV.AMDRootPEM, bare.AzureSEVSNP.AMDRootPEM = milan, milan
		if _, err := PinnedVerifier("custodian 2", kind, measurements, nil, bare); err == nil || !strings.Contains(err.Error(), "pcr_digests") {
			t.Errorf("a custodian pinned on %s by an entry that names no boot: %v", kind, err)
		}
	}
}

// The custodians of a policy as the sentinel deals to them and as their
// words are checked: each with its own signing key, escrow key, endpoint
// and pinned TEE, under the policy's serial and digest.
func TestPolicyGivesTheSentinelItsCustodians(t *testing.T) {
	sentinelKey, _ := operatorKey(t)
	_, key := operatorKey(t)
	p, err := Sign(v3Policy(t, sentinelKey), key)
	must(t, err)
	verifiers, err := p.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	if len(verifiers) != 3 {
		t.Fatalf("%d verifiers", len(verifiers))
	}
	machines, err := p.MachineVerifiers(simulatedAnchor)
	must(t, err)
	c, err := p.SentinelCustody(machines)
	must(t, err)
	digest := hex.EncodeToString(p.Digest())
	// How it asks for words and for lineages is the caller's; how it holds a
	// lineage to the policy is the policy's.
	if c.Threshold != 2 || c.PolicySerial != p.Serial || c.PolicySHA256 != digest || len(c.Custodians) != 3 || c.Ask != nil || c.Lineage != nil || c.SetOf == nil || c.SetTaken == nil {
		t.Fatalf("custody %+v", c)
	}
	for i, m := range p.Custody.Custodians {
		got := c.Custodians[i]
		standing, err := m.EscrowKey()
		must(t, err)
		if got.Custodian != m.SigningKeyID || !bytes.Equal(got.Key.Bytes, m.SigningPublicKey) || !got.Standing.Equal(standing) || got.Endpoint != m.Endpoint || got.Verifier == nil || got.Measurements[0] != m.Measurements[0] {
			t.Fatalf("custodian %d: %+v", i+1, got)
		}
		check, err := p.WordCheck(m, sentinel.KeyID(sentinelKey), verifiers)
		must(t, err)
		if check.PolicySerial != p.Serial || check.PolicySHA256 != digest || check.Sentinel != sentinel.KeyID(sentinelKey) || check.Custodian != m.SigningKeyID ||
			check.Index != m.Index || !check.Suite.SameFamily(standing.Suite()) || check.Verifier == nil {
			t.Fatalf("word check of custodian %d: %+v", i+1, check)
		}
	}
	if p.Custody.Retain() != DefaultRetainGenerations {
		t.Fatalf("a policy that does not say keeps %d generations", p.Custody.Retain())
	}

	// What cannot be built.
	if _, err := p.CustodianVerifiers(func(tee.Provider) *tee.VerifierSpec { return nil }); err == nil || !strings.Contains(err.Error(), "nothing was given to verify") {
		t.Fatalf("no anchors: %v", err)
	}
	partial := maps.Clone(machines)
	delete(partial, p.Custody.Custodians[1].SigningKeyID)
	if _, err := p.SentinelCustody(partial); err == nil || !strings.Contains(err.Error(), "no verifier for the TEE of "+p.Custody.Custodians[1].SigningKeyID+", which the set has in place 2") {
		t.Fatalf("a custodian without a verifier: %v", err)
	}
	if _, err := p.WordCheck(p.Custody.Custodians[2], "sentinel-0123456789abcdef", CustodianVerifiers{}); err == nil || !strings.Contains(err.Error(), "no verifier for the TEE of custodian 3") {
		t.Fatalf("a word check without a verifier: %v", err)
	}
	broken := p
	broken.Custody = &Custody{Threshold: 2, Custodians: append([]Custodian(nil), p.Custody.Custodians...)}
	broken.Custody.Custodians[1].EscrowPublicKeyPEM = "not a key"
	if _, err := broken.SentinelCustody(machines); err == nil || !strings.Contains(err.Error(), "custodian 2") {
		t.Fatalf("a custodian whose escrow key does not parse: %v", err)
	}
	if _, err := broken.WordCheck(broken.Custody.Custodians[1], "sentinel-0123456789abcdef", verifiers); err == nil || !strings.Contains(err.Error(), "custodian 2") {
		t.Fatalf("a word check for a custodian whose escrow key does not parse: %v", err)
	}
	broken.Custody.Custodians[1].Kind = "abacus"
	if _, err := broken.CustodianVerifiers(simulatedAnchor); err == nil || !strings.Contains(err.Error(), "custodian 2 kind") {
		t.Fatalf("a custodian of no kind: %v", err)
	}
	one := testPolicy(sentinelKey)
	if v, err := one.CustodianVerifiers(simulatedAnchor); v != nil || err != nil {
		t.Fatalf("a policy of one authority has custodians' verifiers: %v %v", v, err)
	}
	if _, err := one.SentinelCustody(nil); err == nil || !strings.Contains(err.Error(), "names no custodians") {
		t.Fatalf("a policy of one authority gave the sentinel custodians: %v", err)
	}

	// retain_generations: said, and held to its bounds.
	said := v3Policy(t, sentinelKey)
	said.Custody.RetainGenerations = 5
	signed, err := Sign(said, key)
	must(t, err)
	if signed.Custody.Retain() != 5 {
		t.Fatalf("retain %d", signed.Custody.Retain())
	}
	for _, n := range []int{-1, MaxRetainGenerations + 1} {
		bad := v3Policy(t, sentinelKey)
		bad.Custody.RetainGenerations = n
		if _, err := Sign(bad, key); err == nil || !strings.Contains(err.Error(), "retain_generations") {
			t.Fatalf("retain_generations %d: %v", n, err)
		}
	}
	// Under a quarantine a word has room for the segments of the
	// quarantine beside two retains: retain_generations is at most 30.
	for n, ok := range map[int]bool{MaxRetainUnderQuarantine: true, MaxRetainUnderQuarantine + 1: false, MaxRetainGenerations: false} {
		under := v3Policy(t, sentinelKey)
		under.Custody.RetainGenerations, under.QuarantineSeconds = n, 3600
		_, err := Sign(under, key)
		if ok != (err == nil) || (!ok && !strings.Contains(err.Error(), "with a quarantine")) {
			t.Fatalf("retain_generations %d under a quarantine: %v", n, err)
		}
		under.QuarantineSeconds = 0
		if _, err := Sign(under, key); err != nil {
			t.Fatalf("retain_generations %d without a quarantine: %v", n, err)
		}
	}
	if MaxRetainUnderQuarantine != 30 {
		t.Fatalf("retain under a quarantine is bounded at %d", MaxRetainUnderQuarantine)
	}

	// decision_seconds: how long a custodian's decision is open (decision
	// 5), said or not, and held to its bounds. A policy that does not say
	// is the policy it was, to the byte.
	if p.Custody.DecisionLife() != DefaultDecisionLife || strings.Contains(string(mustJSON(t, p)), "decision_seconds") {
		t.Fatalf("a policy that does not say: a decision is open for %s", p.Custody.DecisionLife())
	}
	said = v3Policy(t, sentinelKey)
	said.Custody.DecisionSeconds = 180
	signed, err = Sign(said, key)
	must(t, err)
	if signed.Custody.DecisionLife() != 3*time.Minute || !strings.Contains(string(mustJSON(t, signed)), `"decision_seconds":180`) {
		t.Fatalf("decision life %s", signed.Custody.DecisionLife())
	}
	for _, n := range []int64{-1, int64(MaxDecisionLife/time.Second) + 1} {
		bad := v3Policy(t, sentinelKey)
		bad.Custody.DecisionSeconds = n
		if _, err := Sign(bad, key); err == nil || !strings.Contains(err.Error(), "decision_seconds") {
			t.Fatalf("decision_seconds %d: %v", n, err)
		}
	}

	// lost_seconds: how long a custodian goes without an answer of another
	// before it holds it lost (decision 8), said or not, and held to its
	// bounds. A policy that does not say is the policy it was, to the byte.
	if p.Custody.LostAfter() != DefaultLostAfter || strings.Contains(string(mustJSON(t, p)), "lost_seconds") {
		t.Fatalf("a policy that does not say: a custodian is held lost after %s", p.Custody.LostAfter())
	}
	said = v3Policy(t, sentinelKey)
	said.Custody.LostSeconds = 90
	signed, err = Sign(said, key)
	must(t, err)
	if signed.Custody.LostAfter() != 90*time.Second || !strings.Contains(string(mustJSON(t, signed)), `"lost_seconds":90`) {
		t.Fatalf("lost after %s", signed.Custody.LostAfter())
	}
	for _, n := range []int64{-1, int64(MaxLostAfter/time.Second) + 1} {
		bad := v3Policy(t, sentinelKey)
		bad.Custody.LostSeconds = n
		if _, err := Sign(bad, key); err == nil || !strings.Contains(err.Error(), "lost_seconds") {
			t.Fatalf("lost_seconds %d: %v", n, err)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	must(t, err)
	return raw
}
