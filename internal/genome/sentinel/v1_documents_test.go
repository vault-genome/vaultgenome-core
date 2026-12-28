// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// What a sentinel wrote before custody (ADR 0042) is what this build reads
// and, for one authority, still writes — to the byte. The records in
// testdata/sentinel-v1-documents.json were written by the sentinel of the
// tree the file names (8af6566b, the last before ADR 0042), running as it
// runs: two generations and a heartbeat without a chip; a generation, a
// heartbeat, a compromise report and the closing heartbeat with one. Each
// verifies under the sentinel key, encodes again to the bytes it was read
// from, and — the key being Ed25519, whose signatures are a function of
// the message — is signed again to the same signature: the canonical form
// the sentinel signs has not moved.
func TestV1Documents_AreReadAndWrittenAsBefore(t *testing.T) {
	raw, err := os.ReadFile("testdata/sentinel-v1-documents.json")
	must(t, err)
	var fx struct {
		WrittenBy     string `json:"written_by"`
		SeedHex       string `json:"sentinel_seed_hex"`
		TEEDescriptor string `json:"tee_descriptor"`
		TEESeedHex    string `json:"tee_seed_hex"`
		Documents     []struct {
			File     string `json:"file"`
			Kind     string `json:"kind"`
			Attested bool   `json:"attested"`
			Raw      string `json:"raw"`
		} `json:"documents"`
	}
	must(t, json.Unmarshal(raw, &fx))
	seed, err := hex.DecodeString(fx.SeedHex)
	must(t, err)
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, seed)
	must(t, err)
	pub := key.Public()
	teeSeed, err := hex.DecodeString(fx.TEESeedHex)
	must(t, err)
	primary, err := tee.NewSimulated([]byte(fx.TEEDescriptor), teeSeed)
	must(t, err)
	verifier := tee.NewSimulatedVerifier(primary.PublicKey(), primary.Measurement())

	seen := map[string]int{}
	for _, d := range fx.Documents {
		var (
			again    []byte
			resigned []byte
			signed   []byte
			attested func() (tee.Measurement, error)
		)
		switch d.Kind {
		case "seal-record":
			rec, err := ParseRecord([]byte(d.Raw), pub)
			must(t, err)
			if rec.Schema != SealSchema || rec.Custody != nil || rec.Escrow != EscrowName(rec.Generation) || rec.EscrowKey == "" {
				t.Fatalf("%s: read as %+v", d.File, rec)
			}
			again, err = encode(rec)
			must(t, err)
			signed, attested = rec.Signature, func() (tee.Measurement, error) { return rec.Attested(verifier) }
			rec.Signature, rec.Schema = nil, ""
			rec, err = SignRecord(rec, key)
			must(t, err)
			resigned = rec.Signature
		case "heartbeat":
			h, err := ParseHeartbeat([]byte(d.Raw), pub)
			must(t, err)
			again, err = encode(h)
			must(t, err)
			signed, attested = h.Signature, func() (tee.Measurement, error) { return h.Attested(verifier) }
			h.Signature = nil
			h, err = SignHeartbeat(h, key)
			must(t, err)
			resigned = h.Signature
		case "compromise":
			c, err := ParseCompromise([]byte(d.Raw), pub)
			must(t, err)
			again, err = encode(c)
			must(t, err)
			signed, attested = c.Signature, func() (tee.Measurement, error) { return c.Attested(verifier) }
			c.Signature = nil
			c, err = SignCompromise(c, key)
			must(t, err)
			resigned = c.Signature
		default:
			t.Fatalf("%s: a document of kind %q", d.File, d.Kind)
		}
		seen[d.Kind]++
		if !bytes.Equal(again, []byte(d.Raw)) {
			t.Errorf("%s: encoded again it is\n%s\nand was written as\n%s", d.File, again, d.Raw)
		}
		if !bytes.Equal(resigned, signed) {
			t.Errorf("%s: signed again, the signature differs: what the sentinel signs has moved", d.File)
		}
		m, err := attested()
		switch {
		case d.Attested && (err != nil || !m.Equal(primary.Measurement())):
			t.Errorf("%s: the chip's report over it: %x, %v", d.File, m, err)
		case !d.Attested && err != ErrUnattested:
			t.Errorf("%s: carries no report, and its check says %v", d.File, err)
		}
	}
	if seen["seal-record"] != 3 || seen["heartbeat"] != 3 || seen["compromise"] != 1 {
		t.Fatalf("the fixture of %s holds %v", fx.WrittenBy, seen)
	}
}
