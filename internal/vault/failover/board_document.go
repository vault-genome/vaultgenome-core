// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A custodian signs its board and gives it to the other custodians of its
// policy when one asks (ADR 0044, decision 4). The question carries a
// number of the asker's own, under the asker's signing key; the board
// answers that question and no other, so a board given once cannot be
// given again as a newer one. A board is its custodian's reading — every
// server's score, and the filter a server did not pass —: a custodian
// ranks the fleet by the boards it holds, and applies no filter but its
// own.

// BoardQuerySchema names a custodian's question for another's board, and
// BoardSchema the board as it is given.
const (
	BoardQuerySchema = "vault-genome/fleet-board-query/v1"
	BoardSchema      = "vault-genome/fleet-board/v1"
)

// MaxBoardBytes bounds a question and a board as they are read: the board
// of the largest fleet a policy names is under half of it. MaxBoardNonce
// bounds a question's number.
//
// What a board must be beside its form is said where it is taken
// (ParseBoard): of the policy's fleet, server by server, and in answer to
// the question asked.
const (
	MaxBoardBytes = 64 << 10
	MaxBoardNonce = 64
)

// BoardQuery is one custodian's question to another: your board, as it
// stands now.
type BoardQuery struct {
	Schema string `json:"schema"`
	// PolicySerial and PolicySHA256 are the operator's policy both stand
	// under.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// To is the custodian asked, by its place among the policy's, and
	// Asker the custodian that asks: its signing key ID and its place.
	To    uint32         `json:"to"`
	Asker sentinel.Asker `json:"asker"`
	// Nonce is the asker's number for this question: the board carries it.
	Nonce []byte    `json:"nonce"`
	At    time.Time `json:"at"`
	// Alg is the signature suite the question was signed under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

func (q BoardQuery) unsigned() any { q.Signature = nil; return q }

func (q BoardQuery) form() error {
	switch {
	case q.Schema != BoardQuerySchema:
		return fmt.Errorf("failover: schema %q, want %q", q.Schema, BoardQuerySchema)
	case q.PolicySerial == 0 || !isSHA256Hex(q.PolicySHA256):
		return errors.New("failover: a question for a board names the policy it is under, by serial and digest")
	case q.To == 0:
		return errors.New("failover: a question for a board names the custodian asked, by its place")
	case q.Asker.Server != 0 || q.Asker.Custodian == "" || q.Asker.Index == 0:
		return errors.New("failover: a board is asked for by a custodian, by its signing key ID and its place")
	case q.Asker.Index == q.To:
		return fmt.Errorf("failover: custodian %d asks itself for its board", q.To)
	case len(q.Nonce) < tee.NonceMinBytes || len(q.Nonce) > MaxBoardNonce:
		return fmt.Errorf("failover: a question's number is %d to %d bytes, not %d", tee.NonceMinBytes, MaxBoardNonce, len(q.Nonce))
	case q.At.IsZero():
		return errors.New("failover: a question for a board says when it was asked")
	}
	return nil
}

// SignBoardQuery signs the question under the asker's signing key, which
// signs through sign.
func SignBoardQuery(q BoardQuery, key crypto.SuitePublicKey, sign func(msg []byte) ([]byte, error)) (BoardQuery, error) {
	if sign == nil {
		return BoardQuery{}, errors.New("failover: a question for a board is signed under its asker's key")
	}
	q.Schema, q.Alg = BoardQuerySchema, crypto.RecordAlg(key.Suite)
	if err := q.form(); err != nil {
		return BoardQuery{}, err
	}
	var err error
	if q.Signature, err = signUnder(q.unsigned(), sign); err != nil {
		return BoardQuery{}, fmt.Errorf("failover: sign the question for a board: %w", err)
	}
	return q, nil
}

// EncodeBoardQuery is the question as it is sent.
func EncodeBoardQuery(q BoardQuery) ([]byte, error) { return encodeBoard(q) }

// ParseBoardQuery decodes a question for the board of custodian me under
// p, and accepts it only when it is well formed, is under that policy and
// to that custodian, and verifies under the signing key the policy names
// for the custodian that asks: a board is given to the custodians of its
// policy, and to no one else.
func ParseBoardQuery(raw []byte, p Policy, set []Custodian, me uint32) (BoardQuery, error) {
	var q BoardQuery
	if err := decodeBoard(raw, &q); err != nil {
		return BoardQuery{}, err
	}
	if err := q.form(); err != nil {
		return BoardQuery{}, err
	}
	digest := hex.EncodeToString(p.Digest())
	switch {
	case q.PolicySerial != p.Serial || q.PolicySHA256 != digest:
		return BoardQuery{}, fmt.Errorf("failover: the question is under policy serial %d (%.12s); this custodian stands under serial %d (%.12s)", q.PolicySerial, q.PolicySHA256, p.Serial, digest)
	case q.To != me:
		return BoardQuery{}, fmt.Errorf("failover: the question is to custodian %d; this is custodian %d", q.To, me)
	}
	asker, ok := memberAt(set, q.Asker.Index)
	if !ok || asker.SigningKeyID != q.Asker.Custodian {
		return BoardQuery{}, fmt.Errorf("failover: %s is no custodian of the set in force under policy serial %d: it is given no board", q.Asker, p.Serial)
	}
	if err := verifyUnder(asker, q.Alg, q.unsigned(), q.Signature); err != nil {
		return BoardQuery{}, fmt.Errorf("failover: the question's signature does not verify under the key of %s: %w", q.Asker, err)
	}
	return q, nil
}

// SignedBoard is a custodian's board as it gives it to another custodian
// of its policy: to one question, under its signing key.
type SignedBoard struct {
	Schema       string `json:"schema"`
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Custodian and Index are whose board it is: its signing key ID and
	// its place among the policy's.
	Custodian string `json:"custodian"`
	Index     uint32 `json:"index"`
	// Asker and Nonce are the question it answers.
	Asker sentinel.Asker `json:"asker"`
	Nonce []byte         `json:"nonce"`
	// Turn and Primary are the ring as the custodian's log had it when it
	// counted the board, and At when that was, by its clock.
	Turn    uint64    `json:"turn"`
	Primary uint32    `json:"primary"`
	At      time.Time `json:"at"`
	// Lines are the servers of the fleet, each once, in the order of their
	// indices.
	Lines []SignedLine `json:"lines"`
	// Alg is the signature suite the board was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// SignedLine is one fleet server on a board as it is given: its score, and
// the filter it did not pass when the score is 0.
type SignedLine struct {
	Server uint32 `json:"server"`
	Score  int    `json:"score"`
	Failed string `json:"failed,omitempty"`
}

func (b SignedBoard) unsigned() any { b.Signature = nil; return b }

// boardFilters are the filters a board may name.
var boardFilters = map[string]bool{
	FilterPrimary: true, FilterCompromised: true, FilterStatement: true, FilterCopy: true,
	FilterResources: true, FilterPlace: true, FilterStop: true, FilterMove: true,
}

func (b SignedBoard) form() error {
	switch {
	case b.Schema != BoardSchema:
		return fmt.Errorf("failover: schema %q, want %q", b.Schema, BoardSchema)
	case b.PolicySerial == 0 || !isSHA256Hex(b.PolicySHA256):
		return errors.New("failover: a board names the policy it is under, by serial and digest")
	case b.Custodian == "" || b.Index == 0:
		return errors.New("failover: a board names the custodian whose it is, by its signing key ID and its place")
	case b.At.IsZero():
		return errors.New("failover: a board says when it was counted")
	}
	return linesForm(b.Primary, b.Lines)
}

// linesForm holds the lines of the servers, told in a turn whose primary is
// that server, to what a board has them be: a score from 0 to 100, with
// the filter it did not pass at 0 and nowhere else, and the primary on a
// line of its own, held by the filter that is its.
func linesForm(primary uint32, lines []SignedLine) error {
	named := false
	for _, l := range lines {
		switch {
		case l.Score < 0 || l.Score > 100:
			return fmt.Errorf("failover: fleet server %d has the score %d on the board; a score is 0 to 100", l.Server, l.Score)
		case (l.Score == 0) != (l.Failed != ""):
			return fmt.Errorf("failover: fleet server %d on the board: a server that did not pass a filter has the score 0 and the filter's name, and one that passed has a score and no filter", l.Server)
		case l.Failed != "" && !boardFilters[l.Failed]:
			return fmt.Errorf("failover: fleet server %d on the board did not pass %q, which is no filter of a board", l.Server, l.Failed)
		case (l.Failed == FilterPrimary) != (l.Server == primary):
			return fmt.Errorf("failover: the board is of a turn whose primary is fleet server %d, and its line of fleet server %d does not agree", primary, l.Server)
		}
		named = named || l.Server == primary
	}
	if !named {
		return fmt.Errorf("failover: the board names fleet server %d as the primary of its turn, and has no line of it", primary)
	}
	return nil
}

// linesOfFleet says whether the lines are the servers of p's fleet, each
// once, in the order of their indices.
func linesOfFleet(p Policy, lines []SignedLine) error {
	if len(lines) != len(p.Fleet.Servers) {
		return fmt.Errorf("failover: a board of %d lines under a policy whose fleet is %d servers", len(lines), len(p.Fleet.Servers))
	}
	for i, s := range p.Fleet.Servers {
		if lines[i].Server != s.Index {
			return fmt.Errorf("failover: line %d of the board is of fleet server %d; the policy's fleet has server %d there", i+1, lines[i].Server, s.Index)
		}
	}
	return nil
}

// SignBoard is the board v of custodian me under p as it is given to the
// question q — one ParseBoardQuery took —, signed under me's signing key,
// which signs through sign.
func SignBoard(p Policy, v BoardView, q BoardQuery, me Custodian, sign func(msg []byte) ([]byte, error)) (SignedBoard, error) {
	switch {
	case sign == nil:
		return SignedBoard{}, errors.New("failover: a board is signed under its custodian's key")
	case !p.NamesFleet():
		return SignedBoard{}, fmt.Errorf("failover: policy serial %d names no fleet: there is no board to give", p.Serial)
	}
	b := SignedBoard{
		Schema: BoardSchema, PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()),
		Custodian: me.SigningKeyID, Index: me.Index, Asker: q.Asker, Nonce: q.Nonce,
		Turn: v.Turn, Primary: v.Primary, At: v.At, Alg: crypto.RecordAlg(me.SigningKey().Suite),
	}
	for _, l := range v.Lines {
		b.Lines = append(b.Lines, SignedLine{Server: l.Server, Score: l.Score, Failed: l.Failed})
	}
	if err := b.form(); err != nil {
		return SignedBoard{}, err
	}
	if err := linesOfFleet(p, b.Lines); err != nil {
		return SignedBoard{}, err
	}
	var err error
	if b.Signature, err = signUnder(b.unsigned(), sign); err != nil {
		return SignedBoard{}, fmt.Errorf("failover: sign the board: %w", err)
	}
	return b, nil
}

// EncodeBoard is the board as it is given.
func EncodeBoard(b SignedBoard) ([]byte, error) { return encodeBoard(b) }

// ParseBoard decodes the board custodian from gave to the question q, and
// accepts it only when it is well formed, is under p and of p's fleet, is
// that custodian's — under the signing key the policy names for it — and
// answers that question: the asker and the number are q's.
func ParseBoard(raw []byte, p Policy, set []Custodian, from uint32, q BoardQuery) (SignedBoard, error) {
	var b SignedBoard
	if err := decodeBoard(raw, &b); err != nil {
		return SignedBoard{}, err
	}
	if err := b.form(); err != nil {
		return SignedBoard{}, err
	}
	digest := hex.EncodeToString(p.Digest())
	its, ok := memberAt(set, from)
	switch {
	case !ok:
		return SignedBoard{}, fmt.Errorf("failover: the set in force under policy serial %d has no custodian at place %d", p.Serial, from)
	case b.PolicySerial != p.Serial || b.PolicySHA256 != digest:
		return SignedBoard{}, fmt.Errorf("failover: the board is under policy serial %d (%.12s); it was asked for under serial %d (%.12s)", b.PolicySerial, b.PolicySHA256, p.Serial, digest)
	case b.Index != from || b.Custodian != its.SigningKeyID:
		return SignedBoard{}, fmt.Errorf("failover: the board is custodian %d's (%q); custodian %d (%q) was asked", b.Index, b.Custodian, from, its.SigningKeyID)
	case b.Asker != q.Asker || !bytes.Equal(b.Nonce, q.Nonce):
		return SignedBoard{}, errors.New("failover: the board answers another question than the one asked: it is not taken")
	}
	if err := linesOfFleet(p, b.Lines); err != nil {
		return SignedBoard{}, err
	}
	if err := verifyUnder(its, b.Alg, b.unsigned(), b.Signature); err != nil {
		return SignedBoard{}, fmt.Errorf("failover: the board's signature does not verify under the key of custodian %d: %w", from, err)
	}
	return b, nil
}

// custodianAt is the custodian of the policy at that place.
func (p Policy) custodianAt(index uint32) (Custodian, bool) {
	if p.Custody == nil {
		return Custodian{}, false
	}
	return memberAt(p.Custody.Custodians, index)
}

// memberAt is the custodian of a set at that place: of the set in force,
// which a re-dealing may have changed from the policy's own.
func memberAt(set []Custodian, index uint32) (Custodian, bool) {
	for _, c := range set {
		if c.Index == index {
			return c, true
		}
	}
	return Custodian{}, false
}

// isSHA256Hex says whether s is a SHA-256 digest in lower-case hex.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// encodeBoard is a question or a board as it is sent.
func encodeBoard(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// decodeBoard reads a question or a board, whole and with nothing after it,
// into v (decodeAtMost).
func decodeBoard(raw []byte, v any) error { return decodeAtMost(raw, MaxBoardBytes, v) }

// signUnder is a signature over a document without its signature, by a key
// that signs through sign.
func signUnder(unsigned any, sign func(msg []byte) ([]byte, error)) ([]byte, error) {
	if sign == nil {
		return nil, errors.New("no key to sign it under")
	}
	msg, err := crypto.CanonicalJSON(unsigned)
	if err != nil {
		return nil, err
	}
	return sign(msg)
}

// verifyUnder holds a signature over a document without its signature to
// the signing key the policy names for machine m.
func verifyUnder(m Custodian, alg crypto.SignatureSuite, unsigned any, signature []byte) error {
	msg, err := crypto.CanonicalJSON(unsigned)
	if err != nil {
		return err
	}
	return m.SigningKey().VerifyRecord(alg, msg, signature)
}

// decodeAtMost reads one document, whole and with nothing after it, into v:
// a field v does not have, a second value, or more than limit bytes is
// refused.
func decodeAtMost(raw []byte, limit int, v any) error {
	if len(raw) > limit {
		return fmt.Errorf("failover: %d bytes; a document of its kind is at most %d", len(raw), limit)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("failover: decode: %w", err)
	}
	if !safejson.Ended(dec) {
		return errors.New("failover: trailing data")
	}
	return nil
}
