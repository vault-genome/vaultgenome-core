// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package escrow

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// SharesSchema names the document that stands beside a bundle when the
// genome's key is held by custodians in shares (ADR 0042): in place of
// one escrow envelope to one authority, a share of the key for each
// custodian, encapsulated to that custodian's escrow key, and the
// commitments every share is checked against.
const SharesSchema = "vault-genome/key-shares/v1"

const sharesAADLabel = "vault-genome key-shares v1\x00"

// Shares is a genome key dealt to its custodians. Nothing in it is
// secret from anyone but the custodians' own shares, each of which only
// its custodian opens, and fewer of which than the threshold say nothing
// of the key.
type Shares struct {
	Schema string `json:"schema"`
	// KeyID is the genome key that was split.
	KeyID string `json:"key_id"`
	// Scheme is the sharing (keyshare.Scheme) and Threshold how many
	// shares give the key.
	Scheme    string `json:"scheme"`
	Threshold int    `json:"threshold"`
	// Sharing names this dealing of the key: the ID of its commitments.
	// A seal record names it too, and so says which commitments are the
	// sentinel's.
	Sharing     string               `json:"sharing"`
	Commitments keyshare.Commitments `json:"commitments"`
	// Shares are the custodians' shares in the order of their indices,
	// from 1.
	Shares []SealedShare `json:"shares"`
}

// SealedShare is one custodian's share of a key.
type SealedShare struct {
	Index uint32 `json:"index"`
	// Custodian is the tag of the public key the share is encapsulated
	// to: it names the key of that custodian that opens it.
	Custodian  string `json:"custodian"`
	Suite      string `json:"suite"`
	Ciphertext []byte `json:"ciphertext"`
	// Word is the custodian's word that offered that key, as the
	// custodian gave it, when the key is one it named for this share and
	// not its escrow key in the operator's policy (ADR 0042, decision 4).
	// It is not this package's to read: whoever holds the policy holds
	// the word to the custodian's signature and its chip's report, and
	// the key it offers to Custodian.
	Word json.RawMessage `json:"word,omitempty"`
}

// MaxWordBytes bounds the word a share may carry.
const MaxWordBytes = 64 << 10

// Recipient is one custodian a share is dealt to: the key the share is
// encapsulated to and, when that key came in a word of the custodian's,
// that word.
type Recipient struct {
	Key  PublicKey
	Word []byte
}

// sharesAAD binds a share's envelope to the key, the dealing, the share's
// place in it and the dealing's size: an envelope moved to another
// document, another index or another set of commitments does not open.
func sharesAAD(keyID, sharing string, index uint32, threshold, total int) []byte {
	b := append([]byte(sharesAADLabel), keyID...)
	b = append(b, 0)
	b = append(b, sharing...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, index)
	b = binary.BigEndian.AppendUint32(b, uint32(threshold))
	return binary.BigEndian.AppendUint32(b, uint32(total))
}

// CheckCustodians holds a threshold and the custodians' escrow keys to
// what a sharing needs, before anything is split: at least
// keyshare.MinThreshold shares to give a key back and no more than there
// are custodians, at most keyshare.MaxShares custodians, and for each an
// escrow key of its own.
func CheckCustodians(threshold int, custodians []PublicKey) error {
	if threshold < keyshare.MinThreshold || threshold > len(custodians) || len(custodians) > keyshare.MaxShares {
		return fmt.Errorf("escrow: custody of %d of %d: the threshold is at least %d and at most the number of custodians, and there are at most %d custodians",
			threshold, len(custodians), keyshare.MinThreshold, keyshare.MaxShares)
	}
	seen := make(map[string]bool, len(custodians))
	for i, pub := range custodians {
		if pub.IsZero() {
			return fmt.Errorf("escrow: custodian %d has no escrow public key", i+1)
		}
		tag := KeyTag(pub)
		if seen[tag] {
			// Two shares to one key would be one custodian holding two
			// shares of one sharing.
			return fmt.Errorf("escrow: escrow key %s is named for two custodians", tag)
		}
		seen[tag] = true
	}
	return nil
}

// SealShares splits dek, the key keyID names, into one share for each of
// the custodians' escrow keys, any threshold of which give it back, and
// encapsulates each share to its custodian. The shares take the indices
// 1, 2, … in the order of the keys. rnd is the source of the sharing's
// randomness.
func SealShares(dek []byte, keyID string, threshold int, custodians []PublicKey, rnd io.Reader) (Shares, error) {
	to := make([]Recipient, len(custodians))
	for i, pub := range custodians {
		to[i] = Recipient{Key: pub}
	}
	return SealSharesTo(dek, keyID, threshold, to, rnd)
}

// SealSharesTo is SealShares with, for each custodian, the key its share
// goes to and the word that key came in: the document carries the word
// beside the share.
func SealSharesTo(dek []byte, keyID string, threshold int, to []Recipient, rnd io.Reader) (Shares, error) {
	if err := bundle.CheckKey(keyID, dek); err != nil {
		return Shares{}, err
	}
	custodians := make([]PublicKey, len(to))
	for i, r := range to {
		custodians[i] = r.Key
		if len(r.Word) > MaxWordBytes || (len(r.Word) > 0 && !json.Valid(r.Word)) {
			return Shares{}, fmt.Errorf("escrow: the word custodian %d's key came in is not a JSON document of at most %d bytes", i+1, MaxWordBytes)
		}
	}
	if err := CheckCustodians(threshold, custodians); err != nil {
		return Shares{}, err
	}
	shares, cm, err := keyshare.Split(dek, threshold, len(custodians), rnd)
	if err != nil {
		return Shares{}, fmt.Errorf("escrow: seal shares: %w", err)
	}
	// Each share is in its envelope once this returns, and nowhere else in
	// this process (finding A1-3).
	defer func() {
		for i := range shares {
			shares[i].Wipe()
		}
	}()
	doc := Shares{
		Schema: SharesSchema, KeyID: keyID, Scheme: keyshare.Scheme, Threshold: threshold,
		Sharing: cm.ID(), Commitments: cm, Shares: make([]SealedShare, len(shares)),
	}
	for i, sh := range shares {
		pub := custodians[i]
		pt := sh.Bytes()
		ct, err := pub.Suite().Wrap(kms.PurposeEscrowShare, pt, pub.Bytes(), sharesAAD(keyID, doc.Sharing, sh.Index, threshold, len(shares)))
		clear(pt)
		if err != nil {
			return Shares{}, fmt.Errorf("escrow: seal share %d: %w", sh.Index, err)
		}
		doc.Shares[i] = SealedShare{Index: sh.Index, Custodian: KeyTag(pub), Suite: string(pub.Suite()), Ciphertext: ct, Word: to[i].Word}
	}
	return doc, nil
}

// Validate holds the document to its own form: what a reader may rely on
// before it opens anything.
func (d Shares) Validate() error {
	switch {
	case d.Schema != SharesSchema:
		return fmt.Errorf("escrow: schema %q, want %q", d.Schema, SharesSchema)
	case !bundle.IsKeyID(d.KeyID):
		return fmt.Errorf("escrow: %q is not a genome key id", d.KeyID)
	case d.Scheme != keyshare.Scheme:
		return fmt.Errorf("escrow: the shares of %s are of scheme %q, this build reads %q", d.KeyID, d.Scheme, keyshare.Scheme)
	case d.Threshold < keyshare.MinThreshold || d.Threshold != d.Commitments.Threshold():
		return fmt.Errorf("escrow: the shares of %s name a threshold of %d and carry %d commitments", d.KeyID, d.Threshold, d.Commitments.Threshold())
	case len(d.Shares) < d.Threshold || len(d.Shares) > keyshare.MaxShares:
		return fmt.Errorf("escrow: %s has %d shares for a threshold of %d", d.KeyID, len(d.Shares), d.Threshold)
	case d.Sharing != d.Commitments.ID():
		return fmt.Errorf("escrow: the shares of %s name the sharing %s, and their commitments are another's", d.KeyID, d.Sharing)
	}
	if err := d.Commitments.Validate(); err != nil {
		return fmt.Errorf("escrow: the shares of %s: %w", d.KeyID, err)
	}
	seen := make(map[string]bool, len(d.Shares))
	for i, s := range d.Shares {
		switch {
		case s.Index != uint32(i+1):
			return fmt.Errorf("escrow: the shares of %s are not in the order of their indices from 1", d.KeyID)
		case s.Custodian == "" || seen[s.Custodian]:
			return fmt.Errorf("escrow: share %d of %s names no custodian, or one that already has a share", s.Index, d.KeyID)
		case !kms.Suite(s.Suite).Known():
			return fmt.Errorf("escrow: share %d of %s is under an unknown KEM suite %q", s.Index, d.KeyID, s.Suite)
		case len(s.Ciphertext) == 0:
			return fmt.Errorf("escrow: share %d of %s is empty", s.Index, d.KeyID)
		case len(s.Word) > MaxWordBytes:
			return fmt.Errorf("escrow: share %d of %s carries a word of %d bytes; at most %d", s.Index, d.KeyID, len(s.Word), MaxWordBytes)
		}
		seen[s.Custodian] = true
	}
	return nil
}

// Custodians returns the tags of the custodians' escrow keys in the order
// of their indices.
func (d Shares) Custodians() []string {
	tags := make([]string, len(d.Shares))
	for i, s := range d.Shares {
		tags[i] = s.Custodian
	}
	return tags
}

// ErrNoShare says that the document holds no share for the escrow key
// that asked.
var ErrNoShare = errors.New("escrow: no share for this custodian")

// Open gives a custodian its share: the one encapsulated to its escrow
// key, opened, and held to the document's commitments. A share that
// opens and does not check is refused — it is not a share of this key.
func (d Shares) Open(key *PrivateKey) (keyshare.Share, error) {
	if key == nil {
		return keyshare.Share{}, fmt.Errorf("escrow: no escrow private key to open a share of %s with", d.KeyID)
	}
	if err := d.Validate(); err != nil {
		return keyshare.Share{}, err
	}
	tag := KeyTag(key.PublicKey())
	for _, s := range d.Shares {
		if s.Custodian != tag {
			continue
		}
		suite := kms.Suite(s.Suite)
		if !suite.SameFamily(key.Suite()) {
			return keyshare.Share{}, fmt.Errorf("escrow: share %d of %s is under KEM suite %q, this custodian's escrow key is under %q", s.Index, d.KeyID, s.Suite, key.Suite())
		}
		raw := key.Bytes()
		pt, err := suite.Unwrap(kms.PurposeEscrowShare, s.Ciphertext, raw, sharesAAD(d.KeyID, d.Sharing, s.Index, d.Threshold, len(d.Shares)))
		clear(raw)
		if err != nil {
			return keyshare.Share{}, fmt.Errorf("escrow: open share %d of %s: %w", s.Index, d.KeyID, err)
		}
		sh, err := keyshare.ParseShare(pt)
		clear(pt)
		if err != nil {
			return keyshare.Share{}, fmt.Errorf("escrow: share %d of %s: %w", s.Index, d.KeyID, err)
		}
		if sh.Index != s.Index {
			return keyshare.Share{}, fmt.Errorf("escrow: the envelope of share %d of %s holds a share with index %d", s.Index, d.KeyID, sh.Index)
		}
		if err := d.Commitments.Check(sh); err != nil {
			return keyshare.Share{}, fmt.Errorf("escrow: share %d of %s: %w", s.Index, d.KeyID, err)
		}
		return sh, nil
	}
	return keyshare.Share{}, fmt.Errorf("%w: %s holds none for escrow key %s", ErrNoShare, d.KeyID, tag)
}

// Marshal encodes the document.
func (d Shares) Marshal() ([]byte, error) {
	raw, err := d.compact()
	if err != nil {
		return nil, err
	}
	if limit := MaxSharesBytes(len(d.Shares)) - 1; len(raw) > limit {
		return nil, fmt.Errorf("escrow: the shares of %s are %d bytes; a document of %d shares is at most %d", d.KeyID, len(raw), len(d.Shares), limit)
	}
	return raw, nil
}

// compact is the document as Marshal writes it: compact, and with nothing
// escaped that JSON lets stand, so that a word is in it as it came and no
// longer. Indented, the words would be indented too, and a shares file
// would be as long as their structure makes it; and json.Marshal writes
// each <, > and & of a word in six bytes. Either way what a shares file
// can be would turn on more than the bounds the policy is held to.
func (d Shares) compact() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// MaxSharesBytes is the most bytes a shares document of n shares is, as
// Marshal writes it and with the newline the sentinel ends its file with
// (finding A1-7): every field at the most it can be under the bounds the
// operator's policy is held to — n shares, at most keyshare.MaxShares, and
// as many commitments; the longest key ID a genome key has; each share's
// envelope under the longest encapsulation of every suite there is,
// read-only ones too, for an older file is read as well; the longest suite
// name, and an index of three digits; each word at MaxWordBytes. The
// writer writes no longer a file (Marshal), and every reader and route of
// a shares file takes one as long.
func MaxSharesBytes(n int) int {
	n = max(1, min(n, keyshare.MaxShares))
	return bounds.headOf(n) + n*bounds.entryOf() + (n - 1) + 1
}

// sharesBounds keeps what MaxSharesBytes is made of: the longest entry of
// a share, measured once, and the longest head of a document of n shares —
// the document but its shares — for each n asked.
type sharesBounds struct {
	once  sync.Once
	entry int
	mu    sync.Mutex
	head  map[int]int
}

var bounds = &sharesBounds{head: map[int]int{}}

// entryOf is the length of the longest entry of a share in a document.
func (b *sharesBounds) entryOf() int {
	b.once.Do(func() {
		longest, encap := "", 0
		for _, s := range kms.AllSuites() {
			if len(s) > len(longest) {
				longest = string(s)
			}
			encap = max(encap, s.EncapsulationSize())
		}
		word := bytes.Repeat([]byte{'a'}, MaxWordBytes)
		word[0], word[len(word)-1] = '"', '"'
		entry, err := json.Marshal(SealedShare{Index: keyshare.MaxShares, Custodian: strings.Repeat("f", 2*keyTagBytes), Suite: longest,
			Ciphertext: make([]byte, encap+crypto.GCMNonceSize+keyshare.ShareSize+crypto.GCMTagSize), Word: word})
		if err != nil {
			panic(fmt.Sprintf("escrow: the longest entry of a share does not encode: %v", err))
		}
		b.entry = len(entry)
	})
	return b.entry
}

// headOf is the length of the longest document of n shares with its
// shares left out: the longest genome key ID, a threshold of n, and n
// commitments.
func (b *sharesBounds) headOf(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if head, ok := b.head[n]; ok {
		return head
	}
	cm := make(keyshare.Commitments, n)
	for i := range cm {
		cm[i] = make([]byte, keyshare.PointSize)
	}
	head, err := Shares{Schema: SharesSchema, KeyID: fmt.Sprintf("genome-%012x-g%d-%012x", 0, uint64(math.MaxUint64), 0), Scheme: keyshare.Scheme,
		Threshold: n, Sharing: strings.Repeat("f", 2*sha256.Size), Commitments: cm, Shares: []SealedShare{}}.compact()
	if err != nil {
		panic(fmt.Sprintf("escrow: the longest head of a shares document does not encode: %v", err))
	}
	b.head[n] = len(head)
	return len(head)
}

// ParseShares decodes a shares document, refusing unknown fields and a
// document that does not hold to its form.
func ParseShares(b []byte) (Shares, error) {
	var d Shares
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Shares{}, fmt.Errorf("escrow: %w", err)
	}
	if !safejson.Ended(dec) {
		return Shares{}, errors.New("escrow: trailing data after the shares")
	}
	if err := d.Validate(); err != nil {
		return Shares{}, err
	}
	return d, nil
}
