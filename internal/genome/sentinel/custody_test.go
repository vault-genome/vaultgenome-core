// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// custodianKeys makes n custodians' escrow keys.
func custodianKeys(t *testing.T, n int) ([]*escrow.PrivateKey, []escrow.PublicKey) {
	t.Helper()
	keys, pubs := make([]*escrow.PrivateKey, n), make([]escrow.PublicKey, n)
	for i := range keys {
		k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		must(t, err)
		keys[i], pubs[i] = k, k.PublicKey()
	}
	return keys, pubs
}

// custody is the rig's configuration with the keys going to custodians
// whose escrow keys in the policy are pubs. None of them answers when
// asked for its word until the test has it say one (rig.say): every share
// goes to the escrow key of the policy until then.
func (r *rig) custody(threshold int, pubs []escrow.PublicKey, wires ...Wire) Config {
	r.t.Helper()
	cfg := r.config(wires...)
	cfg.Escrow = escrow.PublicKey{}
	cfg.Custody = &CustodyConfig{Threshold: threshold, PolicySerial: testPolicySerial, PolicySHA256: testPolicySHA256, Ask: r.book()}
	for i, pub := range pubs {
		cfg.Custody.Custodians = append(cfg.Custody.Custodians, r.custodian(i+1, pub).config())
	}
	return cfg
}

// openByShares recovers a generation's payload the way custodians and the
// destination together would: each of the custodians named opens its own
// share, the shares are held to the commitments of the signed record and
// combined, and the key opens the bundle.
func (r *rig) openByShares(rec SealRecord, keys ...*escrow.PrivateKey) ([]byte, error) {
	r.t.Helper()
	_, doc, err := CheckGenomeShares(r.outbox, rec)
	if err != nil {
		return nil, err
	}
	shares := make([]keyshare.Share, len(keys))
	for i, k := range keys {
		if shares[i], err = doc.Open(k); err != nil {
			return nil, err
		}
		if err := rec.Custody.Commitments.Check(shares[i]); err != nil {
			return nil, err
		}
	}
	dek, err := keyshare.Combine(shares, rec.Custody.Commitments)
	if err != nil {
		return nil, err
	}
	if err := bundle.CheckKey(rec.KeyID, dek); err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(filepath.Join(r.outbox, rec.Bundle))
	must(r.t, err)
	payload, h, err := bundle.OpenBytes(blob, dek)
	if err == nil && h.KeyID != rec.KeyID {
		r.t.Fatalf("opened %s, want %s", h.KeyID, rec.KeyID)
	}
	return payload, err
}

func outboxFiles(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	return names
}

// A sentinel whose keys go to custodians deals every generation's key in
// shares: beside the bundle stand the shares and no escrow envelope, the
// signed record carries the commitments and says which custodian has
// which index, every custodian opens its own share and no other, any two
// of the three give the key that opens the bundle, and one gives nothing.
// Each generation is a sharing of its own, under a key of its own.
func TestSentinelDealsEveryKeyToItsCustodians(t *testing.T) {
	r := newRig(t)
	keys, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 1 {
		t.Fatalf("chain %+v", chain)
	}
	rec := chain[0]
	c := rec.Custody
	if rec.Schema != SealSchemaV2 || rec.Escrow != "" || rec.EscrowKey != "" || c == nil {
		t.Fatalf("record %+v", rec)
	}
	if c.Scheme != keyshare.Scheme || c.Threshold != 2 || c.Commitments.Threshold() != 2 || c.Shares != SharesName(0) || len(c.Custodians) != 3 {
		t.Fatalf("custody %+v", c)
	}
	for i, cu := range c.Custodians {
		if cu.Index != uint32(i+1) || cu.EscrowKey != escrow.KeyTag(pubs[i]) {
			t.Fatalf("custodian %d is %+v, want index %d and key %s", i, cu, i+1, escrow.KeyTag(pubs[i]))
		}
	}

	// What is in the outbox: the bundle, the shares, the record, the
	// heartbeat, and what the sentinel's tripwires were armed with. No
	// envelope to one authority, nothing staged.
	files := outboxFiles(t, r.outbox)
	want := map[string]bool{BundleName(0): true, SharesName(0): true, RecordName(0): true, HeartbeatFile: true, ArmingFile: true}
	if len(files) != len(want) {
		t.Fatalf("the outbox holds %v", files)
	}
	for name := range want {
		if !files[name] {
			t.Fatalf("the outbox holds %v, and not %s", files, name)
		}
	}
	// The record as written says where the key went one way only.
	raw, err := os.ReadFile(filepath.Join(r.outbox, RecordName(0)))
	must(t, err)
	var fields map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &fields))
	if _, ok := fields["custody"]; !ok || fields["escrow"] != nil || fields["escrow_key"] != nil || string(fields["schema"]) != `"`+SealSchemaV2+`"` {
		t.Fatalf("the record as written:\n%s", raw)
	}

	// The reader for one authority's envelope names what it found instead.
	if _, _, err := CheckGenome(r.outbox, rec); !errors.Is(err, ErrInShares) || !strings.Contains(err.Error(), "generation 0, 2 of 3") {
		t.Fatalf("CheckGenome on a key in shares: %v", err)
	}
	_, doc, err := CheckGenomeShares(r.outbox, rec)
	must(t, err)
	if doc.KeyID != rec.KeyID || doc.Sharing != c.Commitments.ID() || len(doc.Shares) != 3 {
		t.Fatalf("shares %+v", doc)
	}

	// Every pair of custodians gives the key that opens the bundle.
	var first []byte
	for a := 0; a < 3; a++ {
		for b := a + 1; b < 3; b++ {
			payload, err := r.openByShares(rec, keys[a], keys[b])
			if err != nil {
				t.Fatalf("custodians %d and %d: %v", a+1, b+1, err)
			}
			if first == nil {
				first = payload
			}
			if !bytes.Equal(first, payload) {
				t.Fatalf("custodians %d and %d opened another payload", a+1, b+1)
			}
		}
	}
	// One custodian alone does not, and neither does a stranger's key.
	if _, err := r.openByShares(rec, keys[0]); err == nil || !strings.Contains(err.Error(), "needs 2 shares") {
		t.Fatalf("one custodian alone: %v", err)
	}
	stranger, _ := custodianKeys(t, 1)
	if _, err := r.openByShares(rec, keys[0], stranger[0]); !errors.Is(err, escrow.ErrNoShare) {
		t.Fatalf("a stranger's key: %v", err)
	}

	// The next generation: another key, another sharing, the same chain.
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)
	chain = r.chain()
	if len(chain) != 2 || chain[1].ParentBundleSHA256 != chain[0].BundleSHA256 || chain[1].Custody == nil {
		t.Fatalf("chain %+v", chain)
	}
	if chain[1].KeyID == chain[0].KeyID || chain[1].Custody.Commitments.ID() == chain[0].Custody.Commitments.ID() {
		t.Fatal("two generations under one key or one sharing")
	}
	second, err := r.openByShares(chain[1], keys[2], keys[1])
	must(t, err)
	if bytes.Equal(first, second) {
		t.Fatal("the second generation holds the first state")
	}
	// A share of one generation and a share of another combine to nothing.
	_, doc1, err := CheckGenomeShares(r.outbox, chain[1])
	must(t, err)
	sh0, err := doc.Open(keys[0])
	must(t, err)
	sh1, err := doc1.Open(keys[1])
	must(t, err)
	var bad *keyshare.BadShareError
	if _, err := keyshare.Combine([]keyshare.Share{sh0, sh1}, chain[1].Custody.Commitments); !errors.As(err, &bad) || bad.Index != 1 {
		t.Fatalf("shares of two generations: %v", err)
	}
	if h := r.heartbeat(); h.Last == nil || h.Last.Generation != 1 {
		t.Fatalf("heartbeat %+v", h)
	}

	// A restart resumes the chain it finds, and goes on dealing.
	s, err = New(r.custody(2, pubs))
	must(t, err)
	// It asks its custodians once before it deals a share (TestStartedAgainTheSentinelAsksBeforeItSeals).
	s.AskCustodians(context.Background())
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v3")
	r.tickFor(s, 3*time.Second)
	chain = r.chain()
	if len(chain) != 3 || chain[2].ParentBundleSHA256 != chain[1].BundleSHA256 {
		t.Fatalf("chain after a restart %+v", chain)
	}
	if _, err := r.openByShares(chain[2], keys[0], keys[2]); err != nil {
		t.Fatal(err)
	}
}

// Thresholds and sets other than 2 of 3 are dealt the same way: exactly
// as many custodians as the threshold give the key, in any choice.
func TestSentinelDealsOtherThresholds(t *testing.T) {
	for _, c := range []struct{ k, n int }{{2, 2}, {3, 5}} {
		r := newRig(t)
		keys, pubs := custodianKeys(t, c.n)
		s, err := New(r.custody(c.k, pubs))
		must(t, err)
		r.tickFor(s, 3*time.Second)
		chain := r.chain()
		if len(chain) != 1 || chain[0].Custody.Threshold != c.k || len(chain[0].Custody.Custodians) != c.n {
			t.Fatalf("%d of %d: chain %+v", c.k, c.n, chain)
		}
		if _, err := r.openByShares(chain[0], keys[c.n-c.k:]...); err != nil {
			t.Fatalf("%d of %d, the last %d custodians: %v", c.k, c.n, c.k, err)
		}
		if _, err := r.openByShares(chain[0], keys[:c.k-1]...); err == nil {
			t.Fatalf("%d of %d: %d custodians gave the key", c.k, c.n, c.k-1)
		}
	}
}

// A chain passes from one authority's escrow to custody, and back, without
// a break: each record says where its own key went, and a sentinel that
// starts on such an outbox holds the newest genome to what its record says.
func TestChainPassesFromEscrowToCustodyAndBack(t *testing.T) {
	r := newRig(t)
	keys, pubs := custodianKeys(t, 3)
	r.tickFor(r.sentinel(), 3*time.Second)

	s, err := New(r.custody(2, pubs))
	must(t, err)
	// It continues a chain: it asks its custodians once before it deals a
	// share (TestStartedAgainTheSentinelAsksBeforeItSeals).
	s.AskCustodians(context.Background())
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)

	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v3")
	r.tickFor(r.sentinel(), 3*time.Second)

	chain := r.chain()
	if len(chain) != 3 {
		t.Fatalf("chain %+v", chain)
	}
	for i, wantCustody := range []bool{false, true, false} {
		if (chain[i].Custody != nil) != wantCustody || chain[i].Schema != chain[i].schema() {
			t.Fatalf("generation %d: %+v", i, chain[i])
		}
		if i > 0 && chain[i].ParentBundleSHA256 != chain[i-1].BundleSHA256 {
			t.Fatalf("generation %d does not follow %d", i, i-1)
		}
	}
	first := r.open(chain[0])
	second, err := r.openByShares(chain[1], keys[0], keys[1])
	must(t, err)
	third := r.open(chain[2])
	if bytes.Equal(first, second) || bytes.Equal(second, third) {
		t.Fatal("two generations hold one state")
	}
	// The reader for shares names what it found on an escrowed generation.
	if _, _, err := CheckGenomeShares(r.outbox, chain[0]); err == nil || !strings.Contains(err.Error(), "escrowed to one authority") {
		t.Fatalf("CheckGenomeShares on an escrowed key: %v", err)
	}
}

// The shares in the outbox are held to the signed record, and to nothing
// else. The record names the file by its digest: another generation's
// shares, another dealing of the same key, a document with a custodian or
// a threshold changed, and a damaged file are each another file than the
// one it names, and nothing of them is read; a missing file is missing. A
// file the record did name is held to the rest of the record all the
// same. And a sentinel does not start on any of them.
func TestCheckGenomeSharesTrustsOnlyTheRecord(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(s, 3*time.Second)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v2")
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	path0, path1 := filepath.Join(r.outbox, SharesName(0)), filepath.Join(r.outbox, SharesName(1))
	raw0, err := os.ReadFile(path0)
	must(t, err)
	raw1, err := os.ReadFile(path1)
	must(t, err)
	doc1, err := escrow.ParseShares(raw1)
	must(t, err)

	put := func(d escrow.Shares) {
		t.Helper()
		raw, err := d.Marshal()
		must(t, err)
		must(t, os.WriteFile(path1, raw, 0o644))
	}
	// The file is another than the one the record names, whatever was done
	// to it, and nothing of it is read (ErrOtherShares). Had the sentinel
	// written it and named it in its record, what is wrong with it would be
	// found in it: want says what.
	refused := func(what, want string) {
		t.Helper()
		_, _, err := CheckGenomeShares(r.outbox, chain[1])
		if raw, rerr := os.ReadFile(path1); rerr == nil && !bytes.Equal(raw, raw1) {
			if !errors.Is(err, ErrOtherShares) {
				t.Fatalf("%s: %v, want the file refused as another than the record names", what, err)
			}
			named := chain[1]
			custody := *named.Custody
			custody.SharesSHA256 = SharesDigest(raw)
			named.Custody = &custody
			_, err = CheckSharesBytes(named, raw)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", what, err)
		}
		if _, err := New(r.custody(2, pubs)); err == nil || !strings.Contains(err.Error(), "does not check out") {
			t.Fatalf("%s: a sentinel started on it: %v", what, err)
		}
	}

	// Another generation's shares under this one's name.
	must(t, os.WriteFile(path1, raw0, 0o644))
	refused("another generation's shares", "holds shares of key")

	// Another dealing of the same key: well formed, and not the one the
	// sentinel signed for.
	again := doc1
	other, err := escrow.ParseShares(raw0)
	must(t, err)
	again.Commitments, again.Sharing = other.Commitments, other.Sharing
	put(again)
	refused("another sharing's commitments", "not the sharing its record commits to")

	// A custodian swapped for another key.
	_, strangers := custodianKeys(t, 1)
	swapped := doc1
	swapped.Shares = append([]escrow.SealedShare{}, doc1.Shares...)
	swapped.Shares[2].Custodian = escrow.KeyTag(strangers[0])
	put(swapped)
	refused("a custodian swapped", "share 3 of gen-000001.genome.shares is not for the custodian the record names")

	// A share fewer than the record names custodians.
	fewer := doc1
	fewer.Shares = doc1.Shares[:2]
	put(fewer)
	refused("a share fewer", "holds 2 shares, the record names 3 custodians")

	// Not a shares document, and no file at all.
	must(t, os.WriteFile(path1, []byte("{}"), 0o644))
	refused("an empty document", "schema")
	must(t, os.Remove(path1))
	if _, _, err := CheckGenomeShares(r.outbox, chain[1]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("without its shares: %v", err)
	}

	// Put back as written, it checks again; and the bundle is held to the
	// record as it is for an escrowed key.
	must(t, os.WriteFile(path1, raw1, 0o644))
	if _, _, err := CheckGenomeShares(r.outbox, chain[1]); err != nil {
		t.Fatal(err)
	}
	b0, err := os.ReadFile(filepath.Join(r.outbox, BundleName(0)))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(r.outbox, BundleName(1)), b0, 0o644))
	refused("another generation's bundle", "hashes to")
}

// The chip's report is over the record with its commitments: a seal the
// chip does not vouch for is not committed and leaves no shares behind,
// and a record whose commitments were changed and signed again with the
// sentinel's key, as a thief of the seed would, has lost the report.
func TestCustodyIsUnderTheChipsReport(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	primary, verifier := simulatedPrimary(t, "primary-v1")
	attestor := &flakyProducer{Simulated: primary}
	cfg := r.custody(2, pubs)
	cfg.Attestor, cfg.AttestorKind = attestor, tee.ProviderSimulated
	s, err := New(cfg)
	must(t, err)
	// The chip answered when the sentinel was armed, and stops before
	// anything is sealed.
	attestor.broken = true

	r.tickFor(s, 4*time.Second)
	if n := len(r.chain()); n != 0 {
		t.Fatalf("sealed %d generations without the chip", n)
	}
	for name := range outboxFiles(t, r.outbox) {
		if strings.HasPrefix(name, ".") || name == BundleName(0) || name == SharesName(0) {
			t.Errorf("left behind without the chip: %s", name)
		}
	}

	attestor.broken = false
	r.tickFor(s, 4*time.Second)
	chain := r.chain()
	if len(chain) != 1 || chain[0].Custody == nil {
		t.Fatalf("chain %+v", chain)
	}
	if m, err := chain[0].Attested(verifier); err != nil || !m.Equal(primary.Measurement()) {
		t.Fatalf("the record's report: %x, %v", m, err)
	}

	// Another sharing's commitments in the record, signed again.
	other, cm, err := keyshare.Split(bytes.Repeat([]byte{7}, keyshare.KeySize), 2, 3, rand.Reader)
	must(t, err)
	_ = other
	forged := chain[0]
	custody := *forged.Custody
	custody.Commitments = cm
	forged.Custody = &custody
	forged, err = SignRecord(forged, r.key)
	must(t, err)
	if err := verify(forged, r.pub); err != nil {
		t.Fatalf("the re-signed record does not even verify: %v", err)
	}
	if _, err := forged.Attested(verifier); err == nil {
		t.Fatal("a record with its commitments changed kept the chip's report")
	}
	// A custodian's key swapped in the record, signed again.
	forged = chain[0]
	custody = *chain[0].Custody
	custody.Custodians = append([]Custodian{}, chain[0].Custody.Custodians...)
	custody.Custodians[0].EscrowKey = "0000000000000000"
	forged.Custody = &custody
	forged, err = SignRecord(forged, r.key)
	must(t, err)
	if _, err := forged.Attested(verifier); err == nil {
		t.Fatal("a record with a custodian changed kept the chip's report")
	}
}

func custodyRecord(t *testing.T, id string, now time.Time) SealRecord {
	t.Helper()
	_, cm, err := keyshare.Split(bytes.Repeat([]byte{3}, keyshare.KeySize), 2, 3, rand.Reader)
	must(t, err)
	r := goodRecord(id, now)
	r.Escrow, r.EscrowKey = "", ""
	r.Custody = &Custody{Scheme: keyshare.Scheme, Threshold: 2, Commitments: cm, Shares: SharesName(1), SharesSHA256: strings.Repeat("5c", 32),
		Custodians:   []Custodian{{1, "aaaaaaaaaaaaaaaa", "custodian-1"}, {2, "bbbbbbbbbbbbbbbb", "custodian-2"}, {3, "cccccccccccccccc", "custodian-3"}},
		PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32)}
	return r
}

// Every field of a record's custody is checked before the sentinel key
// signs it, and again before a reader trusts it; and a record says where
// its key went in one way, the way its schema names.
func TestCustodyRecordRefusesEachDefect(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub := key.Public()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	good := custodyRecord(t, KeyID(pub), now)
	signed, err := SignRecord(good, key)
	must(t, err)
	if signed.Schema != SealSchemaV2 {
		t.Fatalf("schema %q", signed.Schema)
	}
	must(t, verify(signed, pub))
	raw, err := encode(signed)
	must(t, err)
	back, err := ParseRecord(raw, pub)
	must(t, err)
	// What follows a record is trailing data, whatever it is: another
	// record, or a brace or a bracket that closes nothing.
	for _, after := range []string{"{}", "}", "]", " }\n"} {
		if _, err := ParseRecord(append(bytes.Clone(raw), after...), pub); err == nil || !strings.Contains(err.Error(), "trailing data") {
			t.Errorf("a record with %q after it: %v", after, err)
		}
	}
	if back.Custody == nil || back.Custody.Commitments.ID() != good.Custody.Commitments.ID() || back.Custody.InForce != "" ||
		back.Custody.PolicySerial != good.Custody.PolicySerial || back.Custody.PolicySHA256 != good.Custody.PolicySHA256 {
		t.Fatalf("read back as %+v", back)
	}
	// The policy the shares were dealt under is under the signature: with
	// another in its place the record does not verify.
	edited := bytes.Replace(raw, []byte(`"policy_serial": 7`), []byte(`"policy_serial": 8`), 1)
	if bytes.Equal(edited, raw) {
		t.Fatal("the record holds no policy serial to edit")
	}
	if _, err := ParseRecord(edited, pub); err == nil {
		t.Error("a record with the policy its shares were dealt under edited verified")
	}
	// A record whose shares are dealt to a set a re-dealing left in force
	// names that re-dealing by its ID, under the signature: it reads back with
	// it, and with another in its place it does not verify.
	toSet := good
	setCustody := *good.Custody
	setCustody.InForce = strings.Repeat("1", 64)
	toSet.Custody = &setCustody
	toSet, err = SignRecord(toSet, key)
	must(t, err)
	setRaw, err := encode(toSet)
	must(t, err)
	if back, err := ParseRecord(setRaw, pub); err != nil || back.Custody.InForce != setCustody.InForce {
		t.Fatalf("a record naming the set it is dealt to read back as %+v, %v", back.Custody, err)
	}
	if _, err := ParseRecord(bytes.Replace(setRaw, []byte(setCustody.InForce), []byte(strings.Repeat("2", 64)), 1), pub); err == nil {
		t.Error("a record with the set it is dealt to edited verified")
	}

	many := make([]Custodian, keyshare.MaxShares+1)
	for i := range many {
		many[i] = Custodian{Index: uint32(i + 1), EscrowKey: strings.Repeat("a", 12) + string(rune('a'+i%26)) + string(rune('a'+i/26)), Custodian: fmt.Sprintf("custodian-%d", i+1)}
	}
	rows := map[string]func(c *Custody, r *SealRecord){
		"another scheme":                   func(c *Custody, _ *SealRecord) { c.Scheme = "shamir-gf256" },
		"a threshold of one":               func(c *Custody, _ *SealRecord) { c.Threshold, c.Commitments = 1, c.Commitments[:1] },
		"a threshold not the commitments'": func(c *Custody, _ *SealRecord) { c.Threshold = 3 },
		"no commitments":                   func(c *Custody, _ *SealRecord) { c.Commitments = nil },
		"a commitment that is no point": func(c *Custody, _ *SealRecord) {
			c.Commitments = keyshare.Commitments{c.Commitments[0], append([]byte{4}, c.Commitments[1][1:]...)}
		},
		"a commitment cut short": func(c *Custody, _ *SealRecord) {
			c.Commitments = keyshare.Commitments{c.Commitments[0], c.Commitments[1][:48]}
		},
		"no policy it was dealt under":     func(c *Custody, _ *SealRecord) { c.PolicySerial = 0 },
		"a policy of no digest":            func(c *Custody, _ *SealRecord) { c.PolicySHA256 = "" },
		"a policy digest that is none":     func(c *Custody, _ *SealRecord) { c.PolicySHA256 = "ab" },
		"another generation's shares file": func(c *Custody, _ *SealRecord) { c.Shares = SharesName(2) },
		"the escrow file as the shares":    func(c *Custody, _ *SealRecord) { c.Shares = EscrowName(1) },
		"no digest of the shares file":     func(c *Custody, _ *SealRecord) { c.SharesSHA256 = "" },
		"a digest of the file cut short":   func(c *Custody, _ *SealRecord) { c.SharesSHA256 = strings.Repeat("5c", 31) },
		"a digest of the file in caps":     func(c *Custody, _ *SealRecord) { c.SharesSHA256 = strings.Repeat("5C", 32) },
		"fewer custodians than needed":     func(c *Custody, _ *SealRecord) { c.Custodians = c.Custodians[:1] },
		"more custodians than indices":     func(c *Custody, _ *SealRecord) { c.Custodians = many },
		"indices from zero": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{0, "a", "m1"}, {1, "b", "m2"}, {2, "c", "m3"}}
		},
		"indices out of order": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{2, "a", "m1"}, {1, "b", "m2"}, {3, "c", "m3"}}
		},
		"an index skipped": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{1, "a", "m1"}, {2, "b", "m2"}, {4, "c", "m3"}}
		},
		"one key for two custodians": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{1, "a", "m1"}, {2, "b", "m2"}, {3, "a", "m3"}}
		},
		"a custodian without a key": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{1, "a", "m1"}, {2, "", "m2"}, {3, "c", "m3"}}
		},
		"a place that names no machine": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{1, "a", "m1"}, {2, "b", ""}, {3, "c", "m3"}}
		},
		"one machine in two places": func(c *Custody, _ *SealRecord) {
			c.Custodians = []Custodian{{1, "a", "m1"}, {2, "b", "m2"}, {3, "c", "m1"}}
		},
		"a set named by no ID":         func(c *Custody, _ *SealRecord) { c.InForce = "re-dealing-1" },
		"a set named by an ID cut":     func(c *Custody, _ *SealRecord) { c.InForce = strings.Repeat("1", 63) },
		"a set named by an ID in caps": func(c *Custody, _ *SealRecord) { c.InForce = strings.Repeat("A", 64) },
		"an escrow envelope as well":   func(_ *Custody, r *SealRecord) { r.Escrow = EscrowName(1) },
		"an escrow key tag as well":    func(_ *Custody, r *SealRecord) { r.EscrowKey = "k" },
		"both an envelope and a tag":   func(_ *Custody, r *SealRecord) { r.Escrow, r.EscrowKey = EscrowName(1), "k" },
		"the bundle of another place":  func(_ *Custody, r *SealRecord) { r.Bundle = BundleName(2) },
	}
	for name, edit := range rows {
		r := good
		c := *good.Custody
		c.Commitments = append(keyshare.Commitments{}, good.Custody.Commitments...)
		c.Custodians = append([]Custodian{}, good.Custody.Custodians...)
		r.Custody = &c
		edit(&c, &r)
		if _, err := SignRecord(r, key); err == nil {
			t.Errorf("%s: signed", name)
		}
		r.Schema, r.Alg, r.Signature = SealSchemaV2, signed.Alg, signed.Signature
		if err := verify(r, pub); err == nil {
			t.Errorf("%s: verified", name)
		}
	}

	// The schema and the place of the key go together: neither a v1 record
	// with custody nor a v2 record with an envelope is one.
	v1 := signed
	v1.Schema = SealSchema
	if err := verify(v1, pub); err == nil || !strings.Contains(err.Error(), "says where its key went as") {
		t.Errorf("a v1 record with custody: %v", err)
	}
	plain, err := SignRecord(goodRecord(KeyID(pub), now), key)
	must(t, err)
	if plain.Schema != SealSchema {
		t.Fatalf("an escrowed key under schema %q", plain.Schema)
	}
	plain.Schema = SealSchemaV2
	if err := verify(plain, pub); err == nil || !strings.Contains(err.Error(), "says where its key went as") {
		t.Errorf("a v2 record with an envelope: %v", err)
	}

	// A record edited after signing does not verify, whatever was edited.
	for name, edit := range map[string][2]string{
		"the threshold":   {`"threshold": 2`, `"threshold": 3`},
		"the scheme":      {keyshare.Scheme, "shamir-pedersen-p384-v2"},
		"a custodian":     {"aaaaaaaaaaaaaaaa", "dddddddddddddddd"},
		"a machine":       {`"custodian": "custodian-1"`, `"custodian": "custodian-9"`},
		"the shares file": {`"shares": "gen-000001.genome.shares"`, `"shares": "gen-000002.genome.shares"`},
		"an extra field":  {`"threshold": 2`, `"threshold": 2, "note": "x"`},
	} {
		edited := bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(edited, raw) {
			t.Fatalf("%s: nothing to edit in\n%s", name, raw)
		}
		if _, err := ParseRecord(edited, pub); err == nil {
			t.Errorf("a record with %s edited verified", name)
		}
	}
}

// A sentinel is given one place for its keys: one authority's escrow key,
// or custodians that can hold a sharing — never both, never neither.
func TestNewRefusesACustodyThatCannotHoldAKey(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	for name, c := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"escrow and custody both":          {func(c *Config) { c.Escrow = r.escrow.PublicKey() }, "and not both"},
		"neither":                          {func(c *Config) { c.Custody = nil }, "and not both"},
		"a threshold of one":               {func(c *Config) { c.Custody.Threshold = 1 }, "the threshold is at least 2"},
		"a threshold above the custodians": {func(c *Config) { c.Custody.Threshold = 4 }, "custody of 4 of 3"},
		"no custodians":                    {func(c *Config) { c.Custody.Custodians = nil }, "custody of 2 of 0"},
		"a custodian without a key":        {func(c *Config) { c.Custody.Custodians[1].Standing = escrow.PublicKey{} }, "custodian 2 has no escrow public key"},
		"one key for two custodians":       {func(c *Config) { c.Custody.Custodians[2].Standing = pubs[0] }, "named for two custodians"},
		"no policy serial":                 {func(c *Config) { c.Custody.PolicySerial = 0 }, "its serial and its digest required"},
		"no policy digest":                 {func(c *Config) { c.Custody.PolicySHA256 = "ab" }, "its serial and its digest required"},
		"no way to ask":                    {func(c *Config) { c.Custody.Ask = nil }, "a way to ask the custodians for their words required"},
		"a negative time":                  {func(c *Config) { c.Custody.AskEvery = -time.Second }, "must not be negative"},
		"a negative bound":                 {func(c *Config) { c.Custody.AskTimeout = -time.Second }, "must not be negative"},
		"a custodian without a name":       {func(c *Config) { c.Custody.Custodians[0].Custodian = "" }, "custodian 1: a signing key ID of its own required"},
		"two custodians of one name":       {func(c *Config) { c.Custody.Custodians[2].Custodian = c.Custody.Custodians[0].Custodian }, "custodian 3: a signing key ID of its own required"},
		"a custodian that signs nothing":   {func(c *Config) { c.Custody.Custodians[1].Key = crypto.SuitePublicKey{} }, "custodian 2: its signing key required"},
		"a custodian without an endpoint":  {func(c *Config) { c.Custody.Custodians[1].Endpoint = "" }, "custodian 2: the endpoint it is asked at required"},
		"a custodian without a verifier":   {func(c *Config) { c.Custody.Custodians[2].Verifier = nil }, "custodian 3: a verifier for its TEE"},
		"a custodian not pinned":           {func(c *Config) { c.Custody.Custodians[2].Measurements = nil }, "custodian 3: a verifier for its TEE"},
	} {
		cfg := r.custody(2, pubs)
		c.edit(&cfg)
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if files := outboxFiles(t, filepath.Dir(r.outbox)); files["outbox"] {
		t.Error("a refused configuration made an outbox")
	}
}

// shortReader gives n bytes and then fails.
type shortReader struct{ n int }

func (s *shortReader) Read(p []byte) (int, error) {
	if s.n <= 0 {
		return 0, errors.New("entropy source: input/output error")
	}
	if len(p) > s.n {
		p = p[:s.n]
	}
	for i := range p {
		p[i] = byte(s.n + i)
	}
	s.n -= len(p)
	return len(p), nil
}

// When the sharing cannot be made — its randomness fails — nothing of the
// generation is committed and nothing of it is left in the outbox; the
// sentinel says why, keeps its heartbeat and seals when the source answers
// again.
func TestSealByCustodyCommitsNothingWhenTheSharingFails(t *testing.T) {
	r := newRig(t)
	keys, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	src := &shortReader{n: 10}
	cfg.Rand = src
	var logs bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
	s, err := New(cfg)
	must(t, err)
	r.tickFor(s, 5*time.Second)
	if n := len(r.chain()); n != 0 {
		t.Fatalf("sealed %d generations without a sharing", n)
	}
	if !strings.Contains(logs.String(), "seal failed") || !strings.Contains(logs.String(), "random bytes: entropy source") {
		t.Fatalf("the sentinel did not say why:\n%s", logs.String())
	}
	for name := range outboxFiles(t, r.outbox) {
		if name != HeartbeatFile && name != ArmingFile {
			t.Errorf("left behind: %s", name)
		}
	}
	if h := r.heartbeat(); h.Status != StatusWatching || h.Last != nil {
		t.Fatalf("heartbeat %+v", h)
	}

	src.n = 1 << 20
	r.tickFor(s, 3*time.Second)
	chain := r.chain()
	if len(chain) != 1 {
		t.Fatalf("chain %+v", chain)
	}
	if _, err := r.openByShares(chain[0], keys[1], keys[2]); err != nil {
		t.Fatal(err)
	}
}
