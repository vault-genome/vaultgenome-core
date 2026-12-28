// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// wordOf is a word of exactly n bytes, as a custodian's word is: a JSON
// document.
func wordOf(n int) []byte {
	const frame = `{"w":""}`
	return []byte(`{"w":"` + strings.Repeat("a", n-len(frame)) + `"}`)
}

// The bound of a shares document holds the largest a writer makes (finding
// A1-7): of 2, 16 and 255 custodians, each with a key of the suite this
// build writes with the longest encapsulation and a word at MaxWordBytes,
// a threshold of all of them and a key of the longest ID, the document
// Marshal writes, with the newline the sentinel ends its file with, is
// within MaxSharesBytes, and reads back.
func TestMaxSharesBytes_HoldsTheLargestDocumentAWriterMakes(t *testing.T) {
	longest := kms.CurrentSuites()[0]
	for _, s := range kms.CurrentSuites() {
		if s.EncapsulationSize() > longest.EncapsulationSize() {
			longest = s
		}
	}
	word := wordOf(MaxWordBytes)
	require.Len(t, word, MaxWordBytes)
	payload := sha256.Sum256([]byte("payload"))
	for _, n := range []int{2, 16, keyshare.MaxShares} {
		to := make([]Recipient, n)
		for i := range to {
			k, err := GenerateKey(longest)
			require.NoError(t, err)
			to[i] = Recipient{Key: k.PublicKey(), Word: word}
		}
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)
		doc, err := SealSharesTo(dek, bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), math.MaxUint64, dek), n, to, rand.Reader)
		require.NoError(t, err)
		raw, err := doc.Marshal()
		require.NoError(t, err, "%d shares", n)
		require.LessOrEqual(t, len(raw)+1, MaxSharesBytes(n), "%d shares", n)
		back, err := ParseShares(raw)
		require.NoError(t, err)
		require.Equal(t, doc.Sharing, back.Sharing)
		require.JSONEq(t, string(word), string(back.Shares[n-1].Word))
	}
}

// MaxSharesBytes is the longest document of n shares exactly: every field
// of it at its longest, encoded whole, and the newline after it.
func TestMaxSharesBytes_IsTheLongestDocumentExactly(t *testing.T) {
	suite, encap := "", 0
	for _, s := range kms.AllSuites() {
		if len(s) > len(suite) {
			suite = string(s)
		}
		encap = max(encap, s.EncapsulationSize())
	}
	for _, n := range []int{1, 2, 99, 100, keyshare.MaxShares} {
		cm := make(keyshare.Commitments, n)
		for i := range cm {
			cm[i] = make([]byte, keyshare.PointSize)
		}
		doc := Shares{Schema: SharesSchema, KeyID: fmt.Sprintf("genome-%s-g%d-%s", strings.Repeat("0", 12), uint64(math.MaxUint64), strings.Repeat("0", 12)),
			Scheme: keyshare.Scheme, Threshold: n, Sharing: strings.Repeat("f", 64), Commitments: cm}
		for range n {
			doc.Shares = append(doc.Shares, SealedShare{Index: keyshare.MaxShares, Custodian: strings.Repeat("f", 16), Suite: suite,
				Ciphertext: make([]byte, encap+crypto.GCMNonceSize+keyshare.ShareSize+crypto.GCMTagSize), Word: wordOf(MaxWordBytes)})
		}
		raw, err := doc.compact()
		require.NoError(t, err)
		require.Equal(t, len(raw)+1, MaxSharesBytes(n), "%d shares", n)
	}
	require.Equal(t, MaxSharesBytes(keyshare.MaxShares), MaxSharesBytes(keyshare.MaxShares+1), "more shares than a policy may have")
}

// A shares document is written compact, and with nothing escaped JSON lets
// stand: a word is in it as it came — its spaces gone, and no <, > or &
// written as six bytes —, and reads back as the same document. One longer
// than its bound is not written.
func TestShares_MarshalWritesAWordAsItCame(t *testing.T) {
	// Under P-384, which this process can make keys under in every mode:
	// under fips140=only the module refuses X25519 (ADR 0030).
	k, err := GenerateKey(kms.SuiteHPKEP384)
	require.NoError(t, err)
	k2, err := GenerateKey(kms.SuiteHPKEP384)
	require.NoError(t, err)
	word := []byte("{\n  \"s\": \"<a & b>\"\n}")
	dek := make([]byte, 32)
	_, err = rand.Read(dek)
	require.NoError(t, err)
	payload := sha256.Sum256([]byte("payload"))
	doc, err := SealSharesTo(dek, bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), 7, dek), 2, []Recipient{{Key: k.PublicKey(), Word: word}, {Key: k2.PublicKey()}}, rand.Reader)
	require.NoError(t, err)
	raw, err := doc.Marshal()
	require.NoError(t, err)
	require.True(t, bytes.Contains(raw, []byte(`"word":{"s":"<a & b>"}`)), "the word as it came: %s", raw)
	for _, c := range []string{"<", ">", "&"} {
		six, err := json.Marshal(c) // what JSON writes for it unless told not to
		require.NoError(t, err)
		six = bytes.Trim(six, `"`)
		require.Len(t, six, 6)
		require.False(t, bytes.Contains(raw, six), "a %s written as six bytes", c)
	}
	require.False(t, bytes.ContainsAny(raw, "\n"), "the document is not compact")
	back, err := ParseShares(raw)
	require.NoError(t, err)
	again, err := back.Marshal()
	require.NoError(t, err)
	require.Equal(t, raw, again)

	over := doc
	over.Shares = append([]SealedShare(nil), doc.Shares...)
	over.Shares[0].Word = json.RawMessage(wordOf(MaxSharesBytes(2))) // a word as long as the bound of the whole
	_, err = over.Marshal()
	require.ErrorContains(t, err, fmt.Sprintf("a document of 2 shares is at most %d", MaxSharesBytes(2)-1))
}
