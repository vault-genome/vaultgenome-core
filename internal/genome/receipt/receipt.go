// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package receipt is a destination's attested word that it restored a
// genome: which genome (bundle, payload and restored-tree digests), under
// which key release (decision, request, token, key) — or, when the key
// came in custodians' shares, under which releases of which sharing (ADR
// 0042) — and how long it took.
//
// The destination's TEE quotes over Challenge(receipt bytes), so the
// receipt is signed by the same hardware whose Evidence won the key
// release. The source verifies that Evidence with the verifier it used
// for the release, checks the measurement is the one it released to, and
// only then records the restore as completed (ADR 0011). A receipt
// cannot be forged by the network, the operator's scripts, or a host
// that did not attest.
package receipt

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// The receipt formats. A restore whose key one authority released is
// signed for as v1, to the byte as before ADR 0042. A restore whose key
// the destination assembled from custodians' shares is signed for as v2:
// in place of the one release it names every release whose share gave the
// key. When those shares were released in a turn of a fleet's ring (ADR
// 0044, decision 2) it is signed for as v3, which names that turn beside
// the releases; a key assembled under a policy that names no fleet is
// signed for as v2, to the byte as before.
const (
	Schema   = "vault-genome/restore-receipt/v1"
	SchemaV2 = "vault-genome/restore-receipt/v2"
	SchemaV3 = "vault-genome/restore-receipt/v3"
)

// SchemaOf is the schema a receipt has by how its key came: v1 for one
// release (no custody), v3 for shares released in a turn of a fleet's
// ring, v2 for any other shares.
func SchemaOf(c *Custody) string {
	switch {
	case c == nil:
		return Schema
	case c.Ring != nil:
		return SchemaV3
	}
	return SchemaV2
}

// MaxRefused bounds the refused shares a receipt names, and
// MaxRefusedReason the length of each reason: a receipt names the latest
// refusal of each custodian and no more, so what a faulty custodian sends
// grows it by one share at the most; and a policy names at most 255
// custodians (keyshare.MaxShares). Every custodian whose share was refused
// so finds its own token there.
const (
	MaxRefused       = 255
	MaxRefusedReason = 256
)

// MaxSteppedBack bounds the generations a receipt says its destination
// stepped back from. A destination steps back from no more than a receipt
// can name: every step is on the record, or it is not taken.
const MaxSteppedBack = 8

const challengeLabel = "vault-genome restore-receipt v1"

// Receipt describes one completed restore.
type Receipt struct {
	Schema string `json:"schema"`

	// The key release this restore used. A v2 or v3 receipt has no one
	// release: the three IDs are absent and Custody names the releases.
	KeyID      string `json:"key_id"`
	DecisionID string `json:"decision_id,omitempty"`
	RequestID  string `json:"request_id,omitempty"`
	TokenID    string `json:"token_id,omitempty"`

	// Custody is how a v2 or v3 receipt's key came here: the sharing it
	// was assembled from and the custodians' releases that gave it (ADR
	// 0042, decision 6), in a v3 receipt with the turn of the ring they
	// were made in (ADR 0044, decision 2). Absent in a v1 receipt.
	Custody *Custody `json:"custody,omitempty"`

	// The destination that restored it: its TEE family and measurement
	// (hex). The Evidence over this receipt must verify to the same
	// measurement.
	DestinationKind        string `json:"destination_kind"`
	DestinationMeasurement string `json:"destination_measurement"`

	// What was restored.
	BundleSHA256  string `json:"bundle_sha256"`  // hex, of the bundle file
	Generation    uint64 `json:"generation"`     // from the bundle header
	ContentKind   string `json:"content_kind"`   // from the bundle header
	PayloadSHA256 string `json:"payload_sha256"` // "sha256:<hex>", as the header records it
	TreeSHA256    string `json:"tree_sha256"`    // hex, tree.Digest of the restored files
	Files         int    `json:"files"`
	Bytes         int64  `json:"bytes"`

	// When, and how long: from the key's arrival to the restored tree
	// verified, and the restore itself.
	KeyReceivedAt  time.Time `json:"key_received_at"`
	RestoredAt     time.Time `json:"restored_at"`
	RestoreSeconds float64   `json:"restore_seconds"`

	// Gate is the equivalence gate's verdict on the restored model, when
	// the destination ran it: its sealed fixtures recomputed on this
	// hardware and held to their references.
	Gate *Gate `json:"gate,omitempty"`
}

// Custody says how a key that came in shares was assembled.
type Custody struct {
	// Scheme and Threshold are the sharing's; Sharing is its name: the ID
	// of its commitments, the hex of a SHA-256.
	Scheme    string `json:"scheme"`
	Threshold int    `json:"threshold"`
	Sharing   string `json:"sharing"`
	// Ring, in a v3 receipt, is the turn of a fleet's ring every release
	// below was made in (ADR 0044, decision 2): the destination took the
	// shares of one turn, under the policy it stands under, and signs for
	// the restore as the move of that turn. A custodian confirms the
	// restore only when the turn is the one it released in. Absent in a v2
	// receipt.
	Ring *Ring `json:"ring,omitempty"`
	// Releases are the releases whose shares gave the key: as many as the
	// threshold, each by another custodian, in the order of their indices.
	Releases []Release `json:"releases"`
	// Refused are shares that reached the destination for this key under
	// a custodian's signature and were not taken into it: they failed their
	// check, or they are of another sharing than the one the key was
	// assembled from — a custodian may hold a share of more than one
	// (ADR 0042, decision 8) —, before the key was assembled or after it.
	// They gave nothing to the key; the custodian that signed each is
	// named: the latest refusal of each custodian, in the order of their
	// indices. A destination signs its receipt again as one comes after
	// the key was assembled, as for a late release.
	Refused []RefusedShare `json:"refused,omitempty"`
	// Late are the releases that reached the destination for this key and
	// were not needed: of the sharing it was assembled from, checked, there
	// already when the shares of others gave it or come after that — the
	// latest of each custodian, none of those whose shares gave the key, in
	// the order of their indices. A custodian whose share was not needed
	// holds the receipt to its own release here, by its decision, request
	// and token: that binds the restore it confirms to its own alarm, by
	// the destination's signature (finding A6-9). A destination signs its
	// receipt again as a late release comes.
	Late []Release `json:"late,omitempty"`
	// SteppedBack are the generations the destination stepped back from on
	// its way to this key (ADR 0042, decision 6), the newest first: each a
	// generation it held whole, newer than the one restored, that so many
	// custodians refused that as many as the threshold could no longer
	// release it. Absent when it stepped back from none: the generation
	// restored is then the newest it held whole, or under the policy's
	// quarantine the newest it held whole that was sealed by the cutoff.
	SteppedBack []SteppedBack `json:"stepped_back,omitempty"`
}

// Ring names one turn of a fleet's ring: the operator's policy that names
// the fleet, by its serial and the SHA-256 of the signed policy in hex,
// and the turn under it, counted from 0.
type Ring struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Turn         uint64 `json:"turn"`
}

// SteppedBack is one generation a destination stepped back from, with the
// custodians' refusals it counted: as they stood when it last named the
// key it then assembled.
type SteppedBack struct {
	KeyID      string `json:"key_id"`
	Generation uint64 `json:"generation"`
	// Refusals stand in the order of the custodians' indices, one to a
	// custodian.
	Refusals []Refusal `json:"refusals"`
}

// Refusal is one custodian's refusal of a generation, as the destination
// counted it: the custodian by its index and its signing key ID, the
// decision and the request of the handshake the refusal was given in, the
// refusal's own ID, and the reason the custodian gave.
type Refusal struct {
	Index      uint32 `json:"index"`
	Custodian  string `json:"custodian"`
	DecisionID string `json:"decision_id"`
	RequestID  string `json:"request_id"`
	RefusalID  string `json:"refusal_id"`
	Reason     string `json:"reason"`
}

// Release is one custodian's release of its share, as the destination
// took it: the custodian by its index and its signing key ID, and the
// decision, request and token of that custodian's own release.
type Release struct {
	Index      uint32 `json:"index"`
	Custodian  string `json:"custodian"`
	DecisionID string `json:"decision_id"`
	RequestID  string `json:"request_id"`
	TokenID    string `json:"token_id"`
}

// RefusedShare is a share the destination did not take, and why.
type RefusedShare struct {
	Index     uint32 `json:"index"`
	Custodian string `json:"custodian"`
	TokenID   string `json:"token_id"`
	Reason    string `json:"reason"`
}

// Gate is a restored model's gate verdict.
type Gate struct {
	Level          string  `json:"level"` // EXACT, EQUIVALENT or FAIL
	Door           string  `json:"door,omitempty"`
	Fixtures       int     `json:"fixtures"`
	MaxAbsErr      float64 `json:"max_abs_err"`
	MaxRelErr      float64 `json:"max_rel_err"`
	Atol           float64 `json:"atol"`
	Rtol           float64 `json:"rtol"`
	BackendSeconds float64 `json:"backend_seconds"`
}

// Gate levels, in order of fidelity.
const (
	GateExact      = "EXACT"
	GateEquivalent = "EQUIVALENT"
	GateFail       = "FAIL"
)

// Why a destination has no receipt to give: the codes of the classified
// errors its receipt endpoint answers with. The category beside the code
// tells the source that asks whether asking again can help.
const (
	// CodeRestoreInProgress: the key is here and the restore has not
	// finished. Operational: ask again.
	CodeRestoreInProgress = "restore_in_progress"
	// CodeRestoreFailed: the restore failed — the bundle did not open, or
	// a required gate could not be run. Integrity, and final: no receipt
	// will come for this release. A source believes it on the destination's
	// TEE's word beside it (Failure), and on nothing else.
	CodeRestoreFailed = "restore_failed"
	// CodeKeyNotReleased: no release of that key has reached this
	// destination. Operational: a source that has only just released it
	// asks again.
	CodeKeyNotReleased = "key_not_released"
)

// Meets reports whether the gate verdict is at least want (EXACT or
// EQUIVALENT). FAIL meets nothing.
func (g *Gate) Meets(want string) bool {
	if g == nil {
		return false
	}
	switch want {
	case GateExact:
		return g.Level == GateExact
	case GateEquivalent:
		return g.Level == GateExact || g.Level == GateEquivalent
	}
	return false
}

var (
	hex64RE       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	payloadRE     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	measurementRE = regexp.MustCompile(`^([0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$`)
	schemeRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// Validate checks the receipt is complete and well-formed.
func (r Receipt) Validate() error {
	var errs []error
	required := map[string]string{"key_id": r.KeyID, "destination_kind": r.DestinationKind, "content_kind": r.ContentKind}
	switch r.Schema {
	case Schema:
		required["decision_id"], required["request_id"], required["token_id"] = r.DecisionID, r.RequestID, r.TokenID
		if r.Custody != nil {
			errs = append(errs, fmt.Errorf("custody is a section of %s; a %s receipt names one release", SchemaV2, Schema))
		}
	case SchemaV2, SchemaV3:
		if r.DecisionID != "" || r.RequestID != "" || r.TokenID != "" {
			errs = append(errs, fmt.Errorf("a %s receipt names its releases under custody, and no decision_id, request_id or token_id beside them", r.Schema))
		}
		if r.Custody == nil {
			errs = append(errs, errors.New("custody required: the releases the key was assembled from"))
		} else {
			errs = append(errs, r.Custody.validate()...)
			switch ring := r.Custody.Ring; {
			case r.Schema == SchemaV3 && ring == nil:
				errs = append(errs, fmt.Errorf("custody: ring required: a %s receipt names the turn its releases were made in", SchemaV3))
			case r.Schema == SchemaV2 && ring != nil:
				errs = append(errs, fmt.Errorf("custody: ring is a section of %s; a %s receipt names no turn", SchemaV3, SchemaV2))
			case ring != nil && (ring.PolicySerial == 0 || !hex64RE.MatchString(ring.PolicySHA256)):
				errs = append(errs, errors.New("custody: ring: the policy the turn is under is named by a serial from 1 and the 64 hex of its digest"))
			}
			for i, sb := range r.Custody.SteppedBack {
				if sb.KeyID == r.KeyID || sb.Generation <= r.Generation {
					errs = append(errs, fmt.Errorf("custody: stepped_back[%d]: generation %d (key %q) is not newer than generation %d, which was restored: a destination steps back from a newer generation to an older", i, sb.Generation, sb.KeyID, r.Generation))
				}
			}
		}
	default:
		errs = append(errs, fmt.Errorf("schema %q, want %q, %q or %q", r.Schema, Schema, SchemaV2, SchemaV3))
	}
	for name, v := range required {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s required", name))
		}
	}
	if !measurementRE.MatchString(r.DestinationMeasurement) {
		errs = append(errs, errors.New("destination_measurement must be 32, 48 or 64 bytes of hex"))
	}
	if !hex64RE.MatchString(r.BundleSHA256) {
		errs = append(errs, errors.New("bundle_sha256 must be 64 hex"))
	}
	if !payloadRE.MatchString(r.PayloadSHA256) {
		errs = append(errs, errors.New("payload_sha256 must be sha256:<64 hex>"))
	}
	if !hex64RE.MatchString(r.TreeSHA256) {
		errs = append(errs, errors.New("tree_sha256 must be 64 hex"))
	}
	if r.Files <= 0 || r.Bytes < 0 || r.RestoreSeconds < 0 {
		errs = append(errs, errors.New("files, bytes and restore_seconds must be a real restore's"))
	}
	if r.KeyReceivedAt.IsZero() || r.RestoredAt.IsZero() || r.RestoredAt.Before(r.KeyReceivedAt) {
		errs = append(errs, errors.New("key_received_at and restored_at required, in that order"))
	}
	if g := r.Gate; g != nil {
		if g.Level != GateExact && g.Level != GateEquivalent && g.Level != GateFail {
			errs = append(errs, fmt.Errorf("gate level %q", g.Level))
		}
		if g.Fixtures <= 0 || g.MaxAbsErr < 0 || g.MaxRelErr < 0 || g.Atol < 0 || g.Rtol < 0 || g.BackendSeconds < 0 {
			errs = append(errs, errors.New("gate figures must be a real gate's"))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("receipt: %w", err)
	}
	return nil
}

// validate holds a custody section to its form: a sharing by its scheme,
// threshold and name; as many releases as the threshold, each by another
// custodian under another token, in the order of their indices; the late
// releases, each of another custodian than those and under another token,
// in the order of their indices; no more
// refused shares than a receipt may name; and the generations stepped
// back from, the newest first, each with its refusals — one to a
// custodian, in the order of their indices.
func (c *Custody) validate() []error {
	var errs []error
	if !schemeRE.MatchString(c.Scheme) {
		errs = append(errs, fmt.Errorf("custody: scheme %q", c.Scheme))
	}
	if c.Threshold < 2 || c.Threshold > 255 {
		errs = append(errs, fmt.Errorf("custody: threshold %d: a key in shares needs 2 to 255 of them", c.Threshold))
	}
	if !hex64RE.MatchString(c.Sharing) {
		errs = append(errs, errors.New("custody: sharing must be 64 hex"))
	}
	if len(c.Releases) != c.Threshold {
		errs = append(errs, fmt.Errorf("custody: %d releases under a threshold of %d: a key is assembled from exactly as many shares as its threshold", len(c.Releases), c.Threshold))
	}
	custodians, tokens := map[string]bool{}, map[string]bool{}
	for i, rel := range c.Releases {
		switch {
		case rel.Index == 0 || rel.Index > 255:
			errs = append(errs, fmt.Errorf("custody: releases[%d]: index %d: a custodian's index is 1 to 255", i, rel.Index))
		case i > 0 && rel.Index <= c.Releases[i-1].Index:
			errs = append(errs, fmt.Errorf("custody: releases[%d]: index %d after %d: releases stand in the order of their indices, one to an index", i, rel.Index, c.Releases[i-1].Index))
		}
		if rel.Custodian == "" || rel.DecisionID == "" || rel.RequestID == "" || rel.TokenID == "" {
			errs = append(errs, fmt.Errorf("custody: releases[%d]: custodian, decision_id, request_id and token_id required", i))
		}
		if custodians[rel.Custodian] {
			errs = append(errs, fmt.Errorf("custody: releases[%d]: custodian %q released a share already: a key needs as many custodians as its threshold", i, rel.Custodian))
		}
		if tokens[rel.TokenID] {
			errs = append(errs, fmt.Errorf("custody: releases[%d]: token %q is another release's", i, rel.TokenID))
		}
		custodians[rel.Custodian], tokens[rel.TokenID] = true, true
	}
	gave := map[uint32]bool{}
	for _, rel := range c.Releases {
		gave[rel.Index] = true
	}
	for i, rel := range c.Late {
		switch {
		case rel.Index == 0 || rel.Index > 255:
			errs = append(errs, fmt.Errorf("custody: late[%d]: index %d: a custodian's index is 1 to 255", i, rel.Index))
		case i > 0 && rel.Index <= c.Late[i-1].Index:
			errs = append(errs, fmt.Errorf("custody: late[%d]: index %d after %d: late releases stand in the order of their indices, one to an index", i, rel.Index, c.Late[i-1].Index))
		case gave[rel.Index] || custodians[rel.Custodian]:
			errs = append(errs, fmt.Errorf("custody: late[%d]: custodian %d's share gave the key: its release is not late", i, rel.Index))
		}
		if rel.Custodian == "" || rel.DecisionID == "" || rel.RequestID == "" || rel.TokenID == "" {
			errs = append(errs, fmt.Errorf("custody: late[%d]: custodian, decision_id, request_id and token_id required", i))
		}
		if tokens[rel.TokenID] {
			errs = append(errs, fmt.Errorf("custody: late[%d]: token %q is another release's", i, rel.TokenID))
		}
		custodians[rel.Custodian], tokens[rel.TokenID] = true, true
	}
	if len(c.Refused) > MaxRefused {
		errs = append(errs, fmt.Errorf("custody: %d refused shares; a receipt names at most %d", len(c.Refused), MaxRefused))
	}
	for i, ref := range c.Refused {
		if ref.Index == 0 || ref.Index > 255 || ref.Custodian == "" || ref.TokenID == "" {
			errs = append(errs, fmt.Errorf("custody: refused[%d]: index, custodian and token_id required", i))
		}
		if i > 0 && ref.Index <= c.Refused[i-1].Index {
			errs = append(errs, fmt.Errorf("custody: refused[%d]: the refused shares name each custodian once, in the order of their indices", i))
		}
		if ref.Reason == "" || len(ref.Reason) > MaxRefusedReason || strings.ContainsAny(ref.Reason, "\r\n") {
			errs = append(errs, fmt.Errorf("custody: refused[%d]: a reason of one line, at most %d bytes", i, MaxRefusedReason))
		}
	}
	if len(c.SteppedBack) > MaxSteppedBack {
		errs = append(errs, fmt.Errorf("custody: stepped back from %d generations; a receipt names at most %d", len(c.SteppedBack), MaxSteppedBack))
	}
	keys := map[string]bool{}
	for i, sb := range c.SteppedBack {
		switch {
		case sb.KeyID == "":
			errs = append(errs, fmt.Errorf("custody: stepped_back[%d]: key_id required", i))
		case keys[sb.KeyID]:
			errs = append(errs, fmt.Errorf("custody: stepped_back[%d]: key %q is named already", i, sb.KeyID))
		case i > 0 && sb.Generation >= c.SteppedBack[i-1].Generation:
			errs = append(errs, fmt.Errorf("custody: stepped_back[%d]: generation %d after %d: the generations stepped back from stand the newest first", i, sb.Generation, c.SteppedBack[i-1].Generation))
		}
		keys[sb.KeyID] = true
		if len(sb.Refusals) == 0 || len(sb.Refusals) > 255 {
			errs = append(errs, fmt.Errorf("custody: stepped_back[%d]: %d refusals: a generation is stepped back from on the refusals of custodians, one to a custodian", i, len(sb.Refusals)))
		}
		who, ids := map[string]bool{}, map[string]bool{}
		for j, f := range sb.Refusals {
			switch {
			case f.Index == 0 || f.Index > 255:
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: index %d: a custodian's index is 1 to 255", i, j, f.Index))
			case j > 0 && f.Index <= sb.Refusals[j-1].Index:
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: index %d after %d: refusals stand in the order of their indices, one to an index", i, j, f.Index, sb.Refusals[j-1].Index))
			}
			if f.Custodian == "" || f.DecisionID == "" || f.RequestID == "" || f.RefusalID == "" {
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: custodian, decision_id, request_id and refusal_id required", i, j))
			}
			if who[f.Custodian] {
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: custodian %q is counted already: a refusal is one custodian's", i, j, f.Custodian))
			}
			if ids[f.RefusalID] {
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: refusal %q is another custodian's", i, j, f.RefusalID))
			}
			who[f.Custodian], ids[f.RefusalID] = true, true
			if f.Reason == "" || len(f.Reason) > MaxRefusedReason || strings.ContainsAny(f.Reason, "\r\n") {
				errs = append(errs, fmt.Errorf("custody: stepped_back[%d].refusals[%d]: a reason of one line, at most %d bytes", i, j, MaxRefusedReason))
			}
		}
	}
	return errs
}

// Reason fits a reason to what a receipt may carry: one line, of at most
// MaxRefusedReason bytes, with what is too long gone from its middle
// (errors.Brief) and nothing in it that is no character — a character cut in
// two would be written out as another, longer one, and the receipt would no
// longer be the one that was signed for.
func Reason(s string) string { return fitReason(s, MaxRefusedReason) }

// fitReason is s on one line — every run of white space one space — of at
// most limit bytes, made of characters alone.
func fitReason(s string, limit int) string {
	return shared_errors.Brief(strings.Join(strings.Fields(strings.ToValidUTF8(s, "\uFFFD")), " "), limit)
}

// Marshal validates r and encodes it. These bytes are what the
// destination quotes over and what the source verifies.
func (r Receipt) Marshal() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// Parse decodes and validates receipt bytes, refusing unknown fields and
// trailing data.
func Parse(b []byte) (Receipt, error) {
	var r Receipt
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Receipt{}, fmt.Errorf("receipt: %w", err)
	}
	if !safejson.Ended(dec) {
		return Receipt{}, errors.New("receipt: trailing data")
	}
	return r, r.Validate()
}

// Challenge is what the destination's TEE quotes over for these receipt
// bytes: SHA-512(label ‖ u32 BE len ‖ receipt).
func Challenge(receiptBytes []byte) []byte {
	h := sha512.New()
	h.Write([]byte(challengeLabel))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(receiptBytes)))
	h.Write(n[:])
	h.Write(receiptBytes)
	return h.Sum(nil)
}

// Signed is a receipt with the Evidence that vouches for it, as a
// destination serves and stores it.
type Signed struct {
	Receipt  []byte `json:"receipt"`  // Receipt.Marshal output
	Evidence []byte `json:"evidence"` // TEE Evidence over Challenge(Receipt)
}

// Sign marshals r and has the destination's TEE quote over it.
func Sign(r Receipt, p tee.Producer) (Signed, error) {
	b, err := r.Marshal()
	if err != nil {
		return Signed{}, err
	}
	ev, err := p.Quote(tee.Nonce(Challenge(b)))
	if err != nil {
		return Signed{}, fmt.Errorf("receipt: quote: %w", err)
	}
	return Signed{Receipt: b, Evidence: ev}, nil
}

// Verify checks s with v, the verifier for the destination's TEE family,
// and returns the receipt and the measurement its Evidence attests to —
// which must be the measurement the receipt names. Whether that is the
// destination the key was released to is the caller's to check.
func Verify(s Signed, v tee.Verifier) (Receipt, tee.Measurement, error) {
	m, err := v.Verify(tee.Evidence(s.Evidence), tee.Nonce(Challenge(s.Receipt)))
	if err != nil {
		return Receipt{}, nil, fmt.Errorf("receipt: evidence does not verify: %w", err)
	}
	r, err := Parse(s.Receipt)
	if err != nil {
		return Receipt{}, nil, err
	}
	if got := hex.EncodeToString(m); got != r.DestinationMeasurement {
		return Receipt{}, nil, fmt.Errorf("receipt: names measurement %s, but its Evidence attests %s", r.DestinationMeasurement, got)
	}
	return r, m, nil
}

// Save writes s to path atomically (a temporary file beside it, synced,
// then renamed), so a receipt on disk is always whole. A receipt is a
// public statement — digests, identifiers and TEE Evidence, no genome
// material.
func Save(path string, s Signed) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeWhole(path, raw)
}

// writeWhole writes raw to path atomically — a temporary file beside it,
// synced, then renamed in its place —, so what is on disk is always
// whole. It writes only this package's public statements.
func writeWhole(path string, raw []byte) error {
	temporary := "." + filepath.Base(path) + ".tmp-*"
	failed := func(err error) error {
		return fmt.Errorf("receipt: save: %w", shared_errors.Unnumbered(err, temporary))
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), temporary)
	if err != nil {
		return failed(err)
	}
	name := tmp.Name()
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
		return failed(err)
	}
	return nil
}

// Load reads a receipt Save wrote and parses its receipt. It does not
// verify the Evidence; only a verifier for the destination's TEE can.
func Load(path string) (Signed, Receipt, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Signed{}, Receipt{}, fmt.Errorf("receipt: load: %w", err)
	}
	var s Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return Signed{}, Receipt{}, fmt.Errorf("receipt: load %s: %w", path, err)
	}
	r, err := Parse(s.Receipt)
	if err != nil {
		return Signed{}, Receipt{}, fmt.Errorf("receipt: load %s: %w", path, err)
	}
	return s, r, nil
}
