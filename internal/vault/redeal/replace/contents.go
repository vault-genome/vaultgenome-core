// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a machine's parcel holds, statement by statement (ADR 0042, decision
// 8, "How the statements travel").
//
// A parcel is fetched by what it holds: its contents name every statement
// in it by kind, digest and length, and whoever fetches it asks for the
// statements it does not keep, each by its digest. So nothing is read off
// the wire past what the protocol bounds already — a statement of its kind,
// and contents of as many statements as a re-dealing has a member make —,
// and what a machine has taken it does not fetch again.

// ContentsSchema is the schema of a parcel's contents.
const ContentsSchema = "vault-genome/custody-parcel-contents/v1"

// The most statements of each kind one machine's parcel of a re-dealing
// holds. A dealer opens the re-dealing once and deals its share of each
// generation once, of statement.MaxGenerations at the most: a second
// opening, or a second dealing of a generation, shows it wrong and is none
// of its dealings (Member.Dealt). A member accepts the openings once, and
// once each set of dealings that deal one generation at the least; and it
// records once of each acceptance it signed that it is in force. An
// accusation is of a dealing that dealt this machine a sub-share that did
// not check: of each other member of the new set, of a dealing of its at
// the most.
const (
	MaxDealings    = 1 + statement.MaxGenerations
	MaxAcceptances = 1 + statement.MaxGenerations
	MaxInForce     = MaxAcceptances
	// MaxAccusationsOf bounds the accusations of one other member's
	// dealings.
	MaxAccusationsOf = MaxDealings
)

// maxItemBytes bounds one item of a parcel's contents as it is encoded, and
// maxHeadBytes the rest of them.
const (
	maxItemBytes = 256
	maxHeadBytes = 4 << 10
)

// MaxContentsBytes is the most bytes the contents of one machine's parcel of
// the re-dealing take.
func MaxContentsBytes(r statement.Redealing) int {
	return maxHeadBytes + maxItems(r)*maxItemBytes
}

// maxItems is the most statements one machine's parcel of the re-dealing
// holds.
func maxItems(r statement.Redealing) int {
	return MaxDealings + MaxAcceptances + MaxInForce + maxAccusations(r)
}

func maxAccusations(r statement.Redealing) int {
	return max(len(r.To)-1, 0) * MaxAccusationsOf
}

// Item is one statement of a parcel: its kind, as a machine keeps a
// statement of that kind — kept.Dealing for the parcel's maker's dealings,
// kept.Acceptance, kept.InForce, kept.Accusation —, its digest
// (statement.Digest) and its length. An accusation names the dealing it
// accuses (Of, OfBytes): the parcel holds that dealing with it.
type Item struct {
	Kind    kept.Kind `json:"kind"`
	Digest  string    `json:"digest"`
	Bytes   int       `json:"bytes"`
	Of      string    `json:"of,omitempty"`
	OfBytes int       `json:"of_bytes,omitempty"`
}

// Contents is what a parcel holds, item by item, in its order: the
// dealings, the acceptances, the records that something is in force, the
// accusations.
type Contents struct {
	Schema    string              `json:"schema"`
	Redealing statement.Redealing `json:"redealing"`
	Items     []Item              `json:"items"`
}

// Contents is what the parcel holds.
func (p Parcel) Contents() Contents {
	c := Contents{Schema: ContentsSchema, Redealing: p.Redealing, Items: []Item{}}
	for _, part := range []struct {
		kind kept.Kind
		raws [][]byte
	}{{kept.Dealing, p.Dealings}, {kept.Acceptance, p.Acceptances}, {kept.InForce, p.InForce}} {
		for _, raw := range part.raws {
			c.Items = append(c.Items, Item{Kind: part.kind, Digest: statement.Digest(raw), Bytes: len(raw)})
		}
	}
	for _, ch := range p.Charges {
		c.Items = append(c.Items, Item{Kind: kept.Accusation, Digest: statement.Digest(ch.Accusation), Bytes: len(ch.Accusation),
			Of: statement.Digest(ch.Dealing), OfBytes: len(ch.Dealing)})
	}
	return c
}

// Statement is the statement of the parcel of that digest: one of its
// dealings, acceptances, records or accusations, or a dealing an accusation
// accuses. False when it holds none.
func (p Parcel) Statement(digest string) ([]byte, bool) {
	for _, raws := range [][][]byte{p.Dealings, p.Acceptances, p.InForce} {
		for _, raw := range raws {
			if statement.Digest(raw) == digest {
				return raw, true
			}
		}
	}
	for _, ch := range p.Charges {
		for _, raw := range [][]byte{ch.Accusation, ch.Dealing} {
			if statement.Digest(raw) == digest {
				return raw, true
			}
		}
	}
	return nil, false
}

// ParseContents reads the contents of a parcel of the re-dealing r as they
// came: under its schema, of that re-dealing, each item of a kind a parcel
// holds, by a digest, of a length a statement of its kind may have, no
// statement named twice, and no more statements of a kind than one
// machine's parcel of r holds. Contents longer than MaxContentsBytes(r) are
// not read.
func ParseContents(raw []byte, r statement.Redealing) (Contents, error) {
	if limit := MaxContentsBytes(r); len(raw) > limit {
		return Contents{}, fmt.Errorf("replace: contents of %d bytes; those of a parcel of this re-dealing are at most %d", len(raw), limit)
	}
	var c Contents
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Contents{}, fmt.Errorf("replace: the contents of a parcel: %w", err)
	}
	if !safejson.Ended(dec) {
		return Contents{}, errors.New("replace: the contents of a parcel: trailing data")
	}
	switch {
	case c.Schema != ContentsSchema:
		return Contents{}, fmt.Errorf("replace: contents of schema %q; this machine reads %q", c.Schema, ContentsSchema)
	case c.Redealing.ID() != r.ID():
		return Contents{}, errors.New("replace: the contents are of another re-dealing's parcel than this one")
	}
	bound := map[kept.Kind]int{kept.Dealing: MaxDealings, kept.Acceptance: MaxAcceptances, kept.InForce: MaxInForce, kept.Accusation: maxAccusations(r)}
	counted := map[kept.Kind]int{}
	named := map[string]bool{}
	for i, it := range c.Items {
		limit, held := bound[it.Kind]
		if !held {
			return Contents{}, fmt.Errorf("replace: item %d of the contents is a statement of kind %q; a parcel holds none", i, it.Kind)
		}
		if counted[it.Kind]++; counted[it.Kind] > limit {
			return Contents{}, fmt.Errorf("replace: the contents name more statements of kind %q than %d, the most a parcel of this re-dealing holds", it.Kind, limit)
		}
		if err := it.check(); err != nil {
			return Contents{}, fmt.Errorf("replace: item %d of the contents: %w", i, err)
		}
		key := string(it.Kind) + " " + it.Digest
		if named[key] {
			return Contents{}, fmt.Errorf("replace: item %d of the contents names a statement named before it", i)
		}
		named[key] = true
	}
	return c, nil
}

// check holds an item to what a statement of its kind is: a digest, a
// length its kind allows and, for an accusation, the dealing it accuses.
func (it Item) check() error {
	switch {
	case !statement.IsDigest(it.Digest):
		return errors.New("the digest is none")
	case it.Bytes < 1 || it.Bytes > it.Kind.Limit():
		return fmt.Errorf("a statement of kind %q of %d bytes; one is 1 to %d", it.Kind, it.Bytes, it.Kind.Limit())
	case it.Kind != kept.Accusation && (it.Of != "" || it.OfBytes != 0):
		return fmt.Errorf("a statement of kind %q names a dealing it accuses", it.Kind)
	case it.Kind == kept.Accusation && !statement.IsDigest(it.Of):
		return errors.New("an accusation names no dealing it accuses")
	case it.Kind == kept.Accusation && (it.OfBytes < 1 || it.OfBytes > kept.Refused.Limit()):
		return fmt.Errorf("an accusation of a dealing of %d bytes; one is 1 to %d", it.OfBytes, kept.Refused.Limit())
	}
	return nil
}

// Admit holds a statement fetched for the item to it: the bytes of that
// digest and that length.
func (it Item) Admit(raw []byte) error {
	return admit(raw, it.Digest, it.Bytes)
}

// AdmitAccused holds the dealing fetched for an accusation to the item: the
// bytes of the digest and the length it names.
func (it Item) AdmitAccused(raw []byte) error {
	return admit(raw, it.Of, it.OfBytes)
}

func admit(raw []byte, digest string, n int) error {
	switch {
	case len(raw) != n:
		return fmt.Errorf("replace: %d bytes came for a statement of %d", len(raw), n)
	case statement.Digest(raw) != digest:
		return fmt.Errorf("replace: what came is not the statement %.12s", digest)
	}
	return nil
}

// Missing are the items of contents c, of the parcel of the machine in the
// place from, whose statements this machine does not keep: what it fetches.
// A dealing of that machine is kept as one taken or as one refused, and an
// acceptance, a record that something is in force and an accusation as what
// each is. An accusation it keeps it has judged with the dealing accused.
func (m Member) Missing(from uint32, c Contents) ([]Item, error) {
	said := map[kept.Kind][]kept.Statement{}
	for _, kind := range []kept.Kind{kept.Dealing, kept.Refused, kept.Acceptance, kept.InForce, kept.Accusation} {
		s, err := m.Kept.Said(kind)
		if err != nil {
			return nil, err
		}
		said[kind] = s
	}
	var out []Item
	for _, it := range c.Items {
		held := has(said[it.Kind], from, it.Digest)
		if it.Kind == kept.Dealing {
			held = held || has(said[kept.Refused], from, it.Digest)
		}
		if !held {
			out = append(out, it)
		}
	}
	return out, nil
}

// Fetch fetches the statements of the items named, of the parcel whose
// contents c are, each by its digest with fetch — which reads no more than
// the length it is given — and held to its item (Admit, AdmitAccused): an
// accusation with the dealing it accuses. It gives what came as a parcel
// to take (Member.Take), and what did not come or did not hold, each said.
func (c Contents) Fetch(items []Item, fetch func(digest string, n int) ([]byte, error)) (Parcel, []error) {
	p := Parcel{Schema: ParcelSchema, Redealing: c.Redealing}
	var not []error
	get := func(what, digest string, n int, admit func([]byte) error) []byte {
		raw, err := fetch(digest, n)
		if err == nil {
			err = admit(raw)
		}
		if err != nil {
			not = append(not, fmt.Errorf("%s %.12s: %w", what, digest, err))
			return nil
		}
		return raw
	}
	for _, it := range items {
		raw := get(string(it.Kind), it.Digest, it.Bytes, it.Admit)
		if raw == nil {
			continue
		}
		switch it.Kind {
		case kept.Dealing:
			p.Dealings = append(p.Dealings, raw)
		case kept.Acceptance:
			p.Acceptances = append(p.Acceptances, raw)
		case kept.InForce:
			p.InForce = append(p.InForce, raw)
		case kept.Accusation:
			if dealing := get("the dealing accused", it.Of, it.OfBytes, it.AdmitAccused); dealing != nil {
				p.Charges = append(p.Charges, Charge{Accusation: raw, Dealing: dealing})
			}
		}
	}
	return p, not
}
