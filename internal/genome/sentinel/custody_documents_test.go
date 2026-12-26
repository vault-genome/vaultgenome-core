// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// What a sentinel that deals to custodians wrote before a policy could
// name a fleet (ADR 0044), and what its custodians said to it, is what
// this build reads and, under a policy that names no fleet, still writes —
// to the byte. The documents in testdata/sentinel-custody-documents.json
// were written by the tree the file names (d05f97dc, the last before a
// record could name a turn), with its sentinel running as it runs under a
// chip: three generations dealt to three custodians, the heartbeats beside
// them — before any word, with two custodians' words, with a custodian's
// fault —, the custodians' words, one of them as a custodian gives it to
// the sentinel a standby goes on with, a compromise report and the
// heartbeat that closes the outbox. Each verifies under its key and its
// chip, is of the schema it was, encodes again to the bytes it was read
// from, and — the keys being Ed25519, whose signatures are a function of
// the message — is signed again to the same signature: the canonical form
// a sentinel and a custodian sign has not moved.
//
// The fixture was written in FIPS 140-only mode, so that the keys its
// words offer are ones every mode of this build reads.
func TestCustodyDocuments_AreReadAndWrittenAsBeforeTheRing(t *testing.T) {
	raw, err := os.ReadFile("testdata/sentinel-custody-documents.json")
	must(t, err)
	var fx struct {
		WrittenBy     string `json:"written_by"`
		SeedHex       string `json:"sentinel_seed_hex"`
		TEEDescriptor string `json:"tee_descriptor"`
		TEESeedHex    string `json:"tee_seed_hex"`
		PolicySerial  uint64 `json:"policy_serial"`
		PolicySHA256  string `json:"policy_sha256"`
		Custodians    []struct {
			Index         uint32 `json:"index"`
			Custodian     string `json:"custodian"`
			SeedHex       string `json:"signing_seed_hex"`
			TEEDescriptor string `json:"tee_descriptor"`
			TEESeedHex    string `json:"tee_seed_hex"`
		} `json:"custodians"`
		Documents []struct {
			File     string `json:"file"`
			Kind     string `json:"kind"`
			Index    uint32 `json:"index"`
			Restored bool   `json:"restored"`
			Raw      string `json:"raw"`
		} `json:"documents"`
	}
	must(t, json.Unmarshal(raw, &fx))
	unhex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		must(t, err)
		return b
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, unhex(fx.SeedHex))
	must(t, err)
	pub := key.Public()
	primary, err := tee.NewSimulated([]byte(fx.TEEDescriptor), unhex(fx.TEESeedHex))
	must(t, err)
	verifier := tee.NewSimulatedVerifier(primary.PublicKey(), primary.Measurement())
	type custodian struct {
		name string
		key  *crypto.SigningKey
		chip *tee.Simulated
	}
	custodians := map[uint32]custodian{}
	for _, c := range fx.Custodians {
		ck, err := crypto.LoadSigningKey(crypto.SuiteEd25519, unhex(c.SeedHex))
		must(t, err)
		chip, err := tee.NewSimulated([]byte(c.TEEDescriptor), unhex(c.TEESeedHex))
		must(t, err)
		custodians[c.Index] = custodian{name: c.Custodian, key: ck, chip: chip}
	}

	seen := map[string]int{}
	for _, d := range fx.Documents {
		var again, resigned, signed []byte
		kind := d.Kind
		switch d.Kind {
		case "seal-record":
			rec, err := ParseRecord([]byte(d.Raw), pub)
			must(t, err)
			if rec.Schema != SealSchemaV2 || rec.Custody == nil || rec.Custody.PolicySerial != fx.PolicySerial || rec.Custody.PolicySHA256 != fx.PolicySHA256 {
				t.Fatalf("%s: read as %+v", d.File, rec)
			}
			if m, err := rec.Attested(verifier); err != nil || !m.Equal(primary.Measurement()) {
				t.Errorf("%s: the chip's report over it: %x, %v", d.File, m, err)
			}
			again, err = encode(rec)
			must(t, err)
			signed = rec.Signature
			rec.Signature, rec.Schema = nil, ""
			rec, err = SignRecord(rec, key)
			must(t, err)
			resigned = rec.Signature
		case "heartbeat":
			h, err := ParseHeartbeat([]byte(d.Raw), pub)
			must(t, err)
			if h.Schema != HeartbeatSchemaV3 || h.Custody == nil || h.Custody.PolicySerial != fx.PolicySerial || len(h.Custody.Holders) != len(fx.Custodians) {
				t.Fatalf("%s: read as %+v", d.File, h)
			}
			if m, err := h.Attested(verifier); err != nil || !m.Equal(primary.Measurement()) {
				t.Errorf("%s: the chip's report over it: %x, %v", d.File, m, err)
			}
			again, err = encode(h)
			must(t, err)
			signed = h.Signature
			h.Signature, h.Schema = nil, ""
			h, err = SignHeartbeat(h, key)
			must(t, err)
			resigned = h.Signature
		case "compromise":
			c, err := ParseCompromise([]byte(d.Raw), pub)
			must(t, err)
			if c.Schema != CompromiseSchemaV2 || c.Arming == "" || c.Last == nil {
				t.Fatalf("%s: read as %+v", d.File, c)
			}
			if m, err := c.Attested(verifier); err != nil || !m.Equal(primary.Measurement()) {
				t.Errorf("%s: the chip's report over it: %x, %v", d.File, m, err)
			}
			again, err = encode(c)
			must(t, err)
			signed = c.Signature
			c.Signature, c.Schema = nil, ""
			c, err = SignCompromise(c, key)
			must(t, err)
			resigned = c.Signature
		case "word":
			c, ok := custodians[d.Index]
			if !ok {
				t.Fatalf("%s: a word of custodian %d, which the fixture does not name", d.File, d.Index)
			}
			// What the word offers and what it names as restored are read
			// from it as they stand: the check holds the word to itself in
			// both, and to its custodian in everything else.
			var said struct {
				NextKeyPEM string              `json:"next_key_pem"`
				Restored   *RestoredGeneration `json:"restored"`
			}
			must(t, json.Unmarshal([]byte(d.Raw), &said))
			offered, err := escrow.ParsePublicPEM([]byte(said.NextKeyPEM))
			must(t, err)
			if d.Restored != (said.Restored != nil) {
				t.Fatalf("%s: names a generation restored: %v; the fixture says %v", d.File, said.Restored != nil, d.Restored)
			}
			if d.Restored {
				kind = "word-that-goes-on"
			}
			w, next, err := ParseWord([]byte(d.Raw), WordCheck{
				PolicySerial: fx.PolicySerial, PolicySHA256: fx.PolicySHA256, Sentinel: KeyID(pub),
				Custodian: c.name, Index: d.Index, Key: c.key.Public(), Suite: offered.Suite(),
				Verifier:     tee.NewSimulatedVerifier(c.chip.PublicKey(), c.chip.Measurement()),
				Measurements: []string{hexOf(c.chip.Measurement())}, Restored: said.Restored,
			})
			must(t, err)
			if w.Schema != WordSchema || !next.Equal(offered) {
				t.Fatalf("%s: read as %+v", d.File, w)
			}
			again, err = EncodeWord(w)
			must(t, err)
			signed = w.Signature
			w.Signature, w.Schema = nil, ""
			w, err = SignWord(w, c.key.Public(), c.key.Sign)
			must(t, err)
			resigned = w.Signature
		default:
			t.Fatalf("%s: a document of kind %q", d.File, d.Kind)
		}
		seen[kind]++
		if !bytes.Equal(again, []byte(d.Raw)) {
			t.Errorf("%s: encoded again it is\n%s\nand was written as\n%s", d.File, again, d.Raw)
		}
		if !bytes.Equal(resigned, signed) {
			t.Errorf("%s: signed again, the signature differs: what is signed has moved", d.File)
		}
	}
	if seen["seal-record"] != 3 || seen["heartbeat"] != 4 || seen["compromise"] != 1 || seen["word"] != 3 || seen["word-that-goes-on"] != 1 {
		t.Fatalf("the fixture of %s holds %v", fx.WrittenBy, seen)
	}
}
