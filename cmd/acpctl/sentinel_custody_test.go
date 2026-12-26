// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// wordCustodian is one custodian of a test policy: its signing key, its
// simulated chip, its escrow key in the policy, and the endpoint it
// answers at with whatever word the test has it say.
type wordCustodian struct {
	t       *testing.T
	index   uint32
	signing *crypto.SigningKey
	chip    *tee.Simulated
	escrow  *escrow.PrivateKey
	server  *httptest.Server

	mu   sync.Mutex
	word []byte
	seq  uint64
	// restored, when set, is what its words name as the generation the
	// standby's chain goes on from (sentinel.Word.Restored).
	restored *sentinel.RestoredGeneration
}

func (c *wordCustodian) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.Path != sentinel.WordPath || c.word == nil {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(c.word)
}

// say has the custodian answer with a new word under pol for the
// sentinel sid, and returns the key that word offers.
func (c *wordCustodian) say(pol failover.Policy, sid string, held []sentinel.HeldShare) *escrow.PrivateKey {
	c.t.Helper()
	next, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	require.NoError(c.t, err)
	pemBytes, err := escrow.PublicPEM(next.PublicKey())
	require.NoError(c.t, err)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	w := sentinel.Word{
		PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Sentinel: sid,
		Custodian: fmt.Sprintf("custodian-%d", c.index), SigningKey: sentinel.SigningKeyDigest(c.signing.Public()), Index: c.index,
		Seq: c.seq, At: time.Now().UTC(), Held: held, Restored: c.restored, NextKeyPEM: string(pemBytes),
	}
	w, err = sentinel.AttestWord(w, c.chip, tee.ProviderSimulated)
	require.NoError(c.t, err)
	w, err = sentinel.SignWord(w, c.signing.Public(), c.signing.Sign)
	require.NoError(c.t, err)
	c.word, err = sentinel.EncodeWord(w)
	require.NoError(c.t, err)
	return next
}

// custodyPolicy signs a policy for the sentinel whose public key is at
// sentinelPub that names three custodians, any two of whom give a key
// back, and writes it and the operator's public key into dir. edit
// changes the policy before it is signed.
func custodyPolicy(t *testing.T, dir, sentinelPub string, edit func(*failover.Policy)) (policyPath, operatorPub string, custodians []*wordCustodian, pol failover.Policy) {
	t.Helper()
	operator, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	spub, err := readSigningPublicKey(sentinelPub)
	require.NoError(t, err)
	now := time.Now().UTC()
	pol = failover.Policy{
		Serial: 3, IssuedAt: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		SentinelPublicKey: spub.Bytes, SentinelAlg: crypto.RecordAlg(spub.Suite),
		Standby:      failover.Standby{Kind: "simulated", Endpoint: "https://standby.test", Measurements: []string{hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))}},
		Custody:      &failover.Custody{Threshold: 2},
		Triggers:     failover.Triggers{CompromiseReport: true},
		SigningKeyID: "operator-1",
	}
	for i := 1; i <= 3; i++ {
		c := &wordCustodian{t: t, index: uint32(i)}
		c.signing, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		require.NoError(t, err)
		c.chip, err = tee.NewSimulated([]byte("custodian-image"), bytes.Repeat([]byte{byte(0x50 + i)}, 32))
		require.NoError(t, err)
		c.escrow, err = escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		require.NoError(t, err)
		c.server = httptest.NewServer(c)
		t.Cleanup(c.server.Close)
		pemBytes, err := escrow.PublicPEM(c.escrow.PublicKey())
		require.NoError(t, err)
		pol.Custody.Custodians = append(pol.Custody.Custodians, failover.Custodian{
			Index: uint32(i), SigningKeyID: fmt.Sprintf("custodian-%d", i), SigningPublicKey: c.signing.Public().Bytes,
			EscrowPublicKeyPEM: string(pemBytes), Kind: "simulated", Measurements: []string{hex.EncodeToString(c.chip.Measurement())},
			AttestorPublicKey: c.chip.PublicKey(), Endpoint: c.server.URL, Place: fmt.Sprintf("place-%d", i),
		})
		custodians = append(custodians, c)
	}
	if edit != nil {
		edit(&pol)
	}
	pol, err = failover.Sign(pol, operator)
	require.NoError(t, err)
	raw, err := json.Marshal(pol)
	require.NoError(t, err)
	policyPath, operatorPub = filepath.Join(dir, "policy.json"), filepath.Join(dir, "operator.pem")
	require.NoError(t, os.WriteFile(policyPath, raw, 0o644))
	pemBytes, err := operator.Public().PEM()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(operatorPub, pemBytes, 0o644))
	return policyPath, operatorPub, custodians, pol
}

// watchUnderPolicy runs `sentinel watch` under the policy until its
// tripwire fires. before runs once the sentinel has started — its
// heartbeat is in the outbox — and before the state it is to seal is
// written; the run is ended when the outbox holds want generations.
func watchUnderPolicy(t *testing.T, dir, seed, policyPath, operatorPub string, want int, before func(outbox string), extra ...string) (outbox, stderr string) {
	t.Helper()
	state := filepath.Join(dir, "state")
	outbox = filepath.Join(dir, "outbox")
	require.NoError(t, os.MkdirAll(state, 0o755))
	canary := filepath.Join(dir, "canary")
	require.NoError(t, os.WriteFile(canary, []byte("quiet"), 0o600))
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(outbox, sentinel.HeartbeatFile)); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if before != nil {
			before(outbox)
		}
		for g := 0; g < want; g++ {
			_ = os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte(fmt.Sprintf("weights %d", g)), 0o644)
			for {
				if m, _ := filepath.Glob(filepath.Join(outbox, "gen-*.seal.json")); len(m) > g {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
		_ = os.WriteFile(canary, []byte("touched"), 0o600)
	}()
	args := append([]string{"watch", "--content-dir", state, "--outbox", outbox, "--key", seed, "--tripwire", canary,
		"--interval", "20ms", "--settle", "0s", "--ask-every", "10ms",
		"--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-1", "--insecure-simulated-custodians"}, extra...)
	code, _, stderr := runCmd(sentinelRun, args...)
	require.Equal(t, 3, code, stderr)
	return outbox, stderr
}

// A sentinel started under a policy that names custodians deals every
// generation's key to them in shares. While none of them has answered,
// each share goes to the custodian's escrow key in the policy, and the
// heartbeat says that it holds no word of any of them.
func TestSentinel_WatchDealsToThePolicysCustodians(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, custodians, pol := custodyPolicy(t, dir, pub, nil)
	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil)
	require.Contains(t, stderr, "sentinel deals every genome key to custodians in shares")
	require.Contains(t, stderr, `"policy_serial":3`)
	require.Contains(t, stderr, `"threshold":2`)

	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	chain, rejected, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.Len(t, chain, 1)
	rec := chain[0]
	require.Equal(t, sentinel.SealSchemaV2, rec.Schema)
	require.Equal(t, 2, rec.Custody.Threshold)
	keys := make([]*escrow.PrivateKey, len(custodians))
	for i, c := range custodians {
		keys[i] = c.escrow
		require.Equal(t, escrow.KeyTag(c.escrow.PublicKey()), rec.Custody.Custodians[i].EscrowKey)
	}
	_, doc, err := sentinel.CheckGenomeShares(outbox, rec)
	require.NoError(t, err)
	_, err = keyFromShares(t, doc, keys[0], keys[2])
	require.NoError(t, err)

	h, _, err := sentinel.ReadHeartbeat(outbox, pk)
	require.NoError(t, err)
	require.Equal(t, sentinel.HeartbeatSchemaV3, h.Schema)
	arming, _, err := sentinel.ReadArming(outbox, pk)
	require.NoError(t, err)
	require.Equal(t, arming.Digest(), h.Arming)
	require.EqualValues(t, pol.Serial, h.Custody.PolicySerial)
	require.Len(t, h.Custody.Holders, 3)
	for i, holder := range h.Custody.Holders {
		require.Equal(t, fmt.Sprintf("custodian-%d", i+1), holder.Custodian)
		require.Zero(t, holder.Word)
	}
}

// Custodians that have said their words get their shares to the keys
// those words offer; the word is beside the share, and the heartbeat
// names the word of each. The words are asked for over HTTP, and each is
// held to the custodian's signature and its chip's report.
func TestSentinel_WatchDealsToTheKeysOfWords(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, custodians, pol := custodyPolicy(t, dir, pub, nil)
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	sid := sentinel.KeyID(pk)

	offered := make([]*escrow.PrivateKey, 2)
	offered[0] = custodians[0].say(pol, sid, nil)
	offered[1] = custodians[1].say(pol, sid, nil)
	// Custodian three answers with a word of another machine: its chip's
	// report, another signing key. It is not taken.
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	custodians[2].signing = stranger
	custodians[2].say(pol, sid, nil)

	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, func(outbox string) {
		for _, i := range []uint32{1, 2} {
			for {
				if _, err := os.Stat(filepath.Join(outbox, sentinel.WordFile(i))); err == nil {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	})
	require.Contains(t, stderr, "a custodian's word taken")
	require.Contains(t, stderr, "a custodian's word was not taken")
	require.Contains(t, stderr, "the policy's custodian 3 signs under")

	chain, _, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Len(t, chain, 1)
	rec := chain[0]
	require.Equal(t, escrow.KeyTag(offered[0].PublicKey()), rec.Custody.Custodians[0].EscrowKey)
	require.Equal(t, escrow.KeyTag(offered[1].PublicKey()), rec.Custody.Custodians[1].EscrowKey)
	require.Equal(t, escrow.KeyTag(custodians[2].escrow.PublicKey()), rec.Custody.Custodians[2].EscrowKey)
	_, doc, err := sentinel.CheckGenomeShares(outbox, rec)
	require.NoError(t, err)
	require.NotEmpty(t, doc.Shares[0].Word)
	require.NotEmpty(t, doc.Shares[1].Word)
	require.Empty(t, doc.Shares[2].Word)
	_, err = keyFromShares(t, doc, offered[0], offered[1])
	require.NoError(t, err)
	_, err = keyFromShares(t, doc, offered[1], custodians[2].escrow)
	require.NoError(t, err)

	h, _, err := sentinel.ReadHeartbeat(outbox, pk)
	require.NoError(t, err)
	require.EqualValues(t, 1, h.Custody.Holders[0].Word)
	require.EqualValues(t, 1, h.Custody.Holders[1].Word)
	require.Zero(t, h.Custody.Holders[2].Word)
	_, err = os.Stat(filepath.Join(outbox, sentinel.WordFile(3)))
	require.True(t, os.IsNotExist(err), "a word that was not taken is not kept")
}

// The key goes one way, to one authority or to the custodians of a
// policy; and a sentinel is not started under a policy that is not its
// own, that it cannot verify, or whose custodians' reports it has
// nothing to verify with.
func TestSentinel_WatchRefusesAPolicyItCannotDealBy(t *testing.T) {
	dir := t.TempDir()
	seed, pub, escrowPEM := sentinelKeys(t, dir)
	policyPath, operatorPub, _, _ := custodyPolicy(t, dir, pub, nil)
	state := t.TempDir()
	outbox := filepath.Join(dir, "o")
	base := []string{"watch", "--content-dir", state, "--outbox", outbox, "--key", seed}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	under := func(policy string, extra ...string) []string {
		return with(append([]string{"--policy", policy, "--operator-pub", operatorPub, "--operator-kid", "operator-1", "--insecure-simulated-custodians"}, extra...)...)
	}
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		return path
	}

	// Policies that are not this sentinel's to deal by.
	otherDir := t.TempDir()
	_, otherPub, _ := sentinelKeys(t, otherDir)
	anotherSentinel, _, _, _ := custodyPolicy(t, otherDir, otherPub, nil)
	oneAuthorityDir := t.TempDir()
	oneAuthority, oneAuthorityOperator, _, _ := custodyPolicy(t, oneAuthorityDir, pub, func(p *failover.Policy) { p.Custody = nil })
	fleetDir := t.TempDir()
	withFleet, withFleetOperator, _, _ := custodyPolicy(t, fleetDir, pub, func(p *failover.Policy) { fleettest.Of(t, p) })
	pinnedDir := t.TempDir()
	pinned, pinnedOperator, _, _ := custodyPolicy(t, pinnedDir, pub, func(p *failover.Policy) {
		p.Primary = &failover.Primary{Kind: "simulated", Measurements: []string{hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32))}, AttestorPublicKey: bytes.Repeat([]byte{0x01}, 32)}
	})
	sevDir := t.TempDir()
	sev, sevOperator, _, _ := custodyPolicy(t, sevDir, pub, func(p *failover.Policy) {
		p.Custody.Custodians[1].Kind, p.Custody.Custodians[1].AttestorPublicKey = "gcp-sev-snp", nil
		p.Custody.Custodians[1].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x66}, 48))}
	})
	tdxDir := t.TempDir()
	tdx, tdxOperator, _, _ := custodyPolicy(t, tdxDir, pub, func(p *failover.Policy) {
		p.Custody.Custodians[1].Kind, p.Custody.Custodians[1].AttestorPublicKey = "gcp-tdx", nil
		p.Custody.Custodians[1].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x66}, 48))}
	})
	teeSeed := filepath.Join(dir, "tee.seed")
	require.NoError(t, os.WriteFile(teeSeed, bytes.Repeat([]byte{0x09}, 32), 0o600))
	// A policy that names this sentinel the standby's own (ADR 0041), on
	// the simulated TEE the seed above gives under the default descriptor.
	standbyChip, err := tee.NewSimulated([]byte("sentinel"), bytes.Repeat([]byte{0x09}, 32))
	require.NoError(t, err)
	mine, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	primaryDir, standbyDir := t.TempDir(), t.TempDir()
	_, primaryPub, _ := sentinelKeys(t, primaryDir)
	asStandby, asStandbyOperator, _, _ := custodyPolicy(t, standbyDir, primaryPub, func(p *failover.Policy) {
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: mine.Bytes, Alg: crypto.RecordAlg(mine.Suite),
			Measurements: []string{hex.EncodeToString(standbyChip.Measurement())}, AttestorPublicKey: standbyChip.PublicKey()}
	})
	thirdDir := t.TempDir()
	_, thirdPub, _ := sentinelKeys(t, thirdDir)
	third, err := readSigningPublicKey(thirdPub)
	require.NoError(t, err)
	strangerDir := t.TempDir()
	forOthers, forOthersOperator, _, _ := custodyPolicy(t, strangerDir, primaryPub, func(p *failover.Policy) {
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: third.Bytes, Alg: crypto.RecordAlg(third.Suite),
			Measurements: []string{hex.EncodeToString(standbyChip.Measurement())}, AttestorPublicKey: standbyChip.PublicKey()}
	})
	standbys := func(extra ...string) []string {
		return with(append([]string{"--policy", asStandby, "--operator-pub", asStandbyOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians"}, extra...)...)
	}
	// Registries of verifiers, as --custodian-verifiers takes one.
	m48 := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48))
	registry := func(name string, entries ...string) string {
		return write(name, `{"verifiers":[{`+strings.Join(entries, `},{`)+`}]}`)
	}
	sevEntry := func(chain string) string {
		return `"provider":"gcp-sev-snp","expected_measurement_hex":"` + m48 + `","amd_cert_chain_path":"` + chain + `"`
	}
	simulatedEntry := `"provider":"simulated","expected_measurement_hex":"` + hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)) + `","attestor_pubkey_path":"` + teeSeed + `"`

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"neither an authority nor a policy":     {base, "and not both"},
		"both":                                  {under(policyPath, "--escrow-to", escrowPEM), "and not both"},
		"a custodians' flag with an authority":  {with("--escrow-to", escrowPEM, "--ask-every", "1s"), "and not both"},
		"an operator key and no policy":         {with("--operator-pub", operatorPub, "--operator-kid", "operator-1"), "the custodians are named by the operator's policy: pass --policy"},
		"a policy and no operator key":          {with("--policy", policyPath), "--policy needs the operator's key"},
		"a policy and no operator key ID":       {with("--policy", policyPath, "--operator-pub", operatorPub), "--policy needs the operator's key"},
		"a negative asking time":                {under(policyPath, "--ask-every", "-1s"), "--ask-every must not be negative"},
		"an operator key that is none":          {with("--policy", policyPath, "--operator-pub", write("not-a-key.pem", "not a key"), "--operator-kid", "operator-1"), "--operator-pub"},
		"a policy that is not there":            {under(filepath.Join(dir, "absent.json")), "--policy"},
		"a policy that is none":                 {under(write("not-a-policy.json", "{}")), "--policy: failover"},
		"a policy of another signer":            {with("--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-2"), "this authority trusts operator key"},
		"a policy under another key":            {with("--policy", policyPath, "--operator-pub", oneAuthorityOperator, "--operator-kid", "operator-1"), "signature does not verify"},
		"a policy without custodians":           {with("--policy", oneAuthority, "--operator-pub", oneAuthorityOperator, "--operator-kid", "operator-1"), "names no custodians"},
		"a policy with a fleet":                 {with("--policy", withFleet, "--operator-pub", withFleetOperator, "--operator-kid", "operator-1"), "names a fleet of 3 servers"},
		"a policy for another sentinel":         {with("--policy", anotherSentinel, "--operator-pub", filepath.Join(otherDir, "operator.pem"), "--operator-kid", "operator-1"), "this sentinel's key is sentinel-"},
		"a pinned primary and no TEE":           {with("--policy", pinned, "--operator-pub", pinnedOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians"), "this sentinel attests nothing"},
		"a pinned primary and another TEE":      {with("--policy", pinned, "--operator-pub", pinnedOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--tee", "simulated", "--tee-seed", teeSeed), "no record of this sentinel would count"},
		"simulated custodians not allowed":      {with("--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-1"), "only with --insecure-simulated-custodians"},
		"a hardware custodian and no chain":     {with("--policy", sev, "--operator-pub", sevOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians"), "nothing was given to verify a gcp-sev-snp report with"},
		"a registry that is not there":          {with("--policy", sev, "--operator-pub", sevOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--custodian-verifiers", filepath.Join(dir, "absent.json")), "--custodian-verifiers: read verifier_registry_path"},
		"a registry that is none":               {with("--policy", sev, "--operator-pub", sevOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--custodian-verifiers", write("broken.json", "{")), "--custodian-verifiers: decode verifier_registry_path"},
		"a registry with no entry of the kind":  {with("--policy", sev, "--operator-pub", sevOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--custodian-verifiers", registry("tdx.json", `"provider":"gcp-tdx","expected_measurement_hex":"`+m48+`"`)), "nothing was given to verify a gcp-sev-snp report with"},
		"a registry whose AMD chain is none":    {with("--policy", sev, "--operator-pub", sevOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--custodian-verifiers", registry("nochain.json", sevEntry(write("chain.pem", "not a chain")))), "--policy: "},
		"a registry's simulated entry, unasked": {with("--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-1", "--custodian-verifiers", registry("simulated.json", simulatedEntry)), "accepted only with --insecure-simulated-custodians"},
		"a registry with an authority":          {with("--escrow-to", escrowPEM, "--custodian-verifiers", registry("lone.json", simulatedEntry)), "and not both"},
		// The registry has an entry of every kind a release goes to; a
		// machine the policy pins stands on a family whose verifier is
		// held to the policy's measurements (tee.PinnableProviders), and
		// a custodian on another is refused by name.
		"a custodian on a family that is not pinned": {with("--policy", tdx, "--operator-pub", tdxOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians", "--custodian-verifiers",
			registry("tdx-custodian.json", `"provider":"gcp-tdx","expected_measurement_hex":"`+m48+`"`)), "the policy pins a gcp-tdx custodian 2; no verifier this build can run for it (supported: gcp-sev-snp, gcp-sev-snp-vtpm, aws-sev-snp, azure-sev-snp, simulated)"},
		// The standby's own sentinel: named by the policy beside the
		// primary's, always on the standby's chip, and continuing a chain.
		"neither sentinel of the policy":             {with("--policy", forOthers, "--operator-pub", forOthersOperator, "--operator-kid", "operator-1", "--insecure-simulated-custodians"), "and the standby's sentinel sentinel-"},
		"the standby's own sentinel and no TEE":      {standbys(), "names this sentinel the standby's own, whose records count only with the report of the standby's simulated TEE"},
		"the standby's own sentinel on another chip": {standbys("--tee", "simulated", "--tee-seed", teeSeed, "--workload-descriptor", "another-image"), "pins the standby's sentinel as simulated at"},
		"the standby's own sentinel and no parent":   {standbys("--tee", "simulated", "--tee-seed", teeSeed), "pass --parent, the bundle that generation was restored from"},
		"a CA bundle that is not there":              {under(policyPath, "--custodian-ca", filepath.Join(dir, "absent-ca.pem")), "--custodian-ca"},
		"a CA bundle with no certificate":            {under(policyPath, "--custodian-ca", write("ca.pem", "no certificate")), "holds no certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runCmd(sentinelRun, tc.args...)
			require.Equal(t, 2, code, stderr)
			require.Contains(t, stderr, tc.want)
		})
	}
	_, err = os.Stat(outbox)
	require.True(t, os.IsNotExist(err), "a refused sentinel made no outbox")
}

// The sentinel verifies the custodians' words with the custodians' own
// registry of verifiers (--custodian-verifiers): an entry for each kind of
// TEE among them. Under a policy that puts one custodian on an AMD chip in
// Google's cloud it starts with the entry of that kind and deals; a
// simulated entry in the same file, as a dry run's registry has one, is
// read with --insecure-simulated-custodians.
func TestSentinel_WatchVerifiesWordsWithTheCustodiansRegistry(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, _, _ := custodyPolicy(t, dir, pub, func(p *failover.Policy) {
		p.Custody.Custodians[2].Kind, p.Custody.Custodians[2].AttestorPublicKey = "gcp-sev-snp", nil
		p.Custody.Custodians[2].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x66}, 48))}
	})
	chain, err := filepath.Abs(filepath.Join("..", "..", "internal", "shared", "tee", "testdata", "amd", "kds-Milan-cert_chain.pem"))
	require.NoError(t, err)
	attestor := filepath.Join(dir, "attestor.pub")
	require.NoError(t, os.WriteFile(attestor, bytes.Repeat([]byte{0x09}, 32), 0o600))
	registry := filepath.Join(dir, "verifiers.json")
	require.NoError(t, os.WriteFile(registry, []byte(`{"verifiers":[`+
		`{"provider":"simulated","expected_measurement_hex":"`+hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))+`","attestor_pubkey_path":"`+attestor+`"},`+
		`{"provider":"gcp-sev-snp","expected_measurement_hex":"`+hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48))+`","amd_cert_chain_path":"`+chain+`","vcek_cache_dir":"`+dir+`","min_reported_tcb":1}]}`), 0o644))

	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil, "--custodian-verifiers", registry)
	require.Contains(t, stderr, "sentinel deals every genome key to custodians in shares")
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	records, rejected, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.Len(t, records, 1)
	require.Len(t, records[0].Custody.Custodians, 3)
}

// Custodians in three clouds: one on an AMD chip in Google's cloud, one on
// EC2, one on Azure. The sentinel builds a verifier for each from the
// registry's entry of its kind — the VLEK chain for EC2, the chain and the
// boot the vTPM measures for Azure — holds each to the measurement the
// policy pins, starts and deals.
func TestSentinel_WatchUnderAPolicyWithCustodiansInThreeClouds(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	m := func(b byte) []string { return []string{hex.EncodeToString(bytes.Repeat([]byte{b}, 48))} }
	policyPath, operatorPub, _, _ := custodyPolicy(t, dir, pub, func(p *failover.Policy) {
		for i, kind := range []string{"gcp-sev-snp", "aws-sev-snp", "azure-sev-snp"} {
			p.Custody.Custodians[i].Kind, p.Custody.Custodians[i].AttestorPublicKey = kind, nil
			p.Custody.Custodians[i].Measurements = m(byte(0x61 + i))
		}
	})
	testdata := func(parts ...string) string {
		path, err := filepath.Abs(filepath.Join(append([]string{"..", "..", "internal", "shared", "tee", "testdata"}, parts...)...))
		require.NoError(t, err)
		return path
	}
	milan := testdata("amd", "kds-Milan-cert_chain.pem")
	vlek := testdata("aws-sev-snp", "20261029T155800Z", "host-a", "kds", "vlek-Milan-cert_chain.pem")
	expected := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48))
	registry := filepath.Join(dir, "verifiers.json")
	require.NoError(t, os.WriteFile(registry, []byte(`{"verifiers":[`+
		`{"provider":"gcp-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+milan+`","vcek_cache_dir":"`+dir+`"},`+
		`{"provider":"aws-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+vlek+`","csp_ids":["CN=cc-us-east-2.amazonaws.com"]},`+
		`{"provider":"azure-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+milan+`","vcek_cache_dir":"`+dir+`","pcr_digests":["`+hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))+`"]}]}`), 0o644))

	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil, "--custodian-verifiers", registry)
	require.Contains(t, stderr, "sentinel deals every genome key to custodians in shares")
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	records, rejected, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.Len(t, records, 1)
	require.Len(t, records[0].Custody.Custodians, 3)

	// The Azure entry without the boot is no entry: the family's verifier
	// asks for it, and the sentinel says so before it starts.
	bare := filepath.Join(dir, "no-boot.json")
	require.NoError(t, os.WriteFile(bare, []byte(`{"verifiers":[`+
		`{"provider":"gcp-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+milan+`"},`+
		`{"provider":"aws-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+vlek+`"},`+
		`{"provider":"azure-sev-snp","expected_measurement_hex":"`+expected+`","amd_cert_chain_path":"`+milan+`"}]}`), 0o644))
	code, _, stderr := runCmd(sentinelRun, "watch", "--content-dir", filepath.Join(dir, "state"), "--outbox", filepath.Join(dir, "outbox-2"), "--key", seed,
		"--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-1", "--custodian-verifiers", bare)
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "pcr_digests")
}

// A policy that has run out stops a failover, not the keeping of the
// state: the sentinel says so and deals all the same. A custodians' CA
// bundle is taken for their endpoints.
func TestSentinel_WatchUnderAPolicyThatHasRunOut(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, custodians, _ := custodyPolicy(t, dir, pub, func(p *failover.Policy) {
		p.IssuedAt, p.NotAfter = time.Now().Add(-2*time.Hour).UTC(), time.Now().Add(-time.Hour).UTC()
	})
	// A CA bundle, as --custodian-ca takes one: here the certificate of a
	// test server, which signs for no endpoint of the policy.
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsServer.Close()
	ca := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(ca, pemCertificate(tlsServer.Certificate().Raw), 0o644))
	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil, "--custodian-ca", ca)
	require.Contains(t, stderr, "warning: failover: policy serial 3 expired")
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	chain, _, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Len(t, chain, 1)
	require.Equal(t, escrow.KeyTag(custodians[0].escrow.PublicKey()), chain[0].Custody.Custodians[0].EscrowKey)
}

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The standby's own sentinel under custodians (ADR 0041 with ADR 0042,
// step 9a). After a failover the standby starts it under the policy that
// named its key before the failure, on the standby's chip, with the bundle
// it was restored from as its parent. It seals nothing while it holds the
// words of fewer custodians than give a key back — the custodians have
// left the escrow keys of the policy by then — and, once it holds enough,
// seals what the standby produced as the chain's next generation: each
// share to the key its custodian's word names, the share of the custodian
// that was lost to its escrow key of the policy, where nobody takes it.
func TestSentinel_WatchAsTheStandbysOwnSentinel(t *testing.T) {
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	mine, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	sid := sentinel.KeyID(mine)
	teeSeed := filepath.Join(dir, "tee.seed")
	require.NoError(t, os.WriteFile(teeSeed, bytes.Repeat([]byte{0x09}, 32), 0o600))
	chip, err := tee.NewSimulated([]byte("sentinel"), bytes.Repeat([]byte{0x09}, 32))
	require.NoError(t, err)
	_, primaryPub, _ := sentinelKeys(t, t.TempDir())
	policyPath, operatorPub, custodians, pol := custodyPolicy(t, dir, primaryPub, func(p *failover.Policy) {
		p.Standby.Sentinel = &failover.StandbySentinel{PublicKey: mine.Bytes, Alg: crypto.RecordAlg(mine.Suite),
			Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	})
	require.True(t, pol.ContinuesChain())

	// The generation the failover released, restored here.
	parentPath := filepath.Join(dir, "gen-000000.genome")
	sealDir(t, adapterDir(t, "restored"), parentPath, filepath.Join(dir, "gen-000000.key"))
	parent, err := bundle.Identify(parentPath)
	require.NoError(t, err)

	state, outbox, canary := filepath.Join(dir, "state"), filepath.Join(dir, "outbox"), filepath.Join(dir, "canary")
	require.NoError(t, os.MkdirAll(state, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte("weights trained on the standby"), 0o644))
	require.NoError(t, os.WriteFile(canary, []byte("quiet"), 0o600))
	type result struct {
		code   int
		stderr string
	}
	done := make(chan result, 1)
	go func() {
		code, _, stderr := runCmd(sentinelRun, "watch", "--content-dir", state, "--outbox", outbox, "--key", seed, "--tripwire", canary,
			"--interval", "20ms", "--settle", "0s", "--ask-every", "10ms", "--tee", "simulated", "--tee-seed", teeSeed, "--parent", parentPath,
			"--policy", policyPath, "--operator-pub", operatorPub, "--operator-kid", "operator-1", "--insecure-simulated-custodians")
		done <- result{code, stderr}
	}()
	sealed := func() int {
		m, _ := filepath.Glob(filepath.Join(outbox, "gen-*.seal.json"))
		return len(m)
	}
	has := func(name string) func() bool {
		return func() bool { _, err := os.Stat(filepath.Join(outbox, name)); return err == nil }
	}
	require.Eventually(t, has(sentinel.HeartbeatFile), 10*time.Second, 5*time.Millisecond, "the sentinel did not start")

	// No word: it is alive, and seals nothing.
	time.Sleep(200 * time.Millisecond)
	require.Zero(t, sealed(), "a generation sealed with no custodian's word in hand")
	// A word that names another generation restored than the one its chain
	// goes on from it does not take (ADR 0042, decision 11).
	custodians[0].restored = &sentinel.RestoredGeneration{Generation: parent.Header.Generation + 1, BundleSHA256: parent.SHA256}
	custodians[0].say(pol, sid, nil)
	time.Sleep(300 * time.Millisecond)
	require.False(t, has(sentinel.WordFile(1))(), "a word that names another generation restored was taken")
	// One word of the two it needs, naming the bundle it was restored from.
	for _, c := range custodians {
		c.restored = &sentinel.RestoredGeneration{Generation: parent.Header.Generation, BundleSHA256: parent.SHA256}
	}
	offered1 := custodians[0].say(pol, sid, nil)
	require.Eventually(t, has(sentinel.WordFile(1)), 10*time.Second, 5*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	require.Zero(t, sealed(), "a generation sealed with one word of the two needed")
	// Two: custodian two is the one that was lost, and says nothing.
	offered3 := custodians[2].say(pol, sid, nil)
	require.Eventually(t, func() bool { return sealed() == 1 }, 10*time.Second, 5*time.Millisecond, "no generation sealed with two words in hand")
	require.NoError(t, os.WriteFile(canary, []byte("touched"), 0o600))
	res := <-done
	require.Equal(t, 3, res.code, res.stderr)
	require.Contains(t, res.stderr, "this sentinel is the standby's own under the policy")
	require.Contains(t, res.stderr, "the sentinel waits for the custodians' words")

	chain, rejected, err := sentinel.ReadChain(outbox, mine)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.Len(t, chain, 1)
	rec := chain[0]
	require.EqualValues(t, parent.Header.Generation+1, rec.Generation, "the chain's next generation")
	require.Equal(t, parent.SHA256, rec.ParentBundleSHA256)
	require.NotNil(t, rec.Attestation, "on the standby's chip")
	require.Equal(t, escrow.KeyTag(offered1.PublicKey()), rec.Custody.Custodians[0].EscrowKey)
	require.Equal(t, escrow.KeyTag(custodians[1].escrow.PublicKey()), rec.Custody.Custodians[1].EscrowKey)
	require.Equal(t, escrow.KeyTag(offered3.PublicKey()), rec.Custody.Custodians[2].EscrowKey)
	_, doc, err := sentinel.CheckGenomeShares(outbox, rec)
	require.NoError(t, err)
	_, err = keyFromShares(t, doc, offered1, offered3)
	require.NoError(t, err, "the two custodians that are left give the key back")
}
