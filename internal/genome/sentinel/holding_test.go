// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// holdingRig is a custodian that asks and the standby that answers, as a
// policy names them: the custodian's signing key and place, the standby's
// TEE, and what each holds the other's document to.
type holdingRig struct {
	t       *testing.T
	key     *crypto.SigningKey
	standby *tee.Simulated
	asked   HoldingQueryCheck
	answer  HoldingCheck
}

func newHoldingRig(t *testing.T) *holdingRig {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	sentinelKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	standby, err := tee.NewSimulated([]byte("standby-v1"), bytes.Repeat([]byte{0x44}, 32))
	must(t, err)
	policy, sid := strings.Repeat("cd", 32), KeyID(sentinelKey.Public())
	nonce := bytes.Repeat([]byte{0x5a}, tee.NonceMinBytes)
	return &holdingRig{t: t, key: key, standby: standby,
		asked: HoldingQueryCheck{PolicySerial: 7, PolicySHA256: policy, Sentinel: sid,
			Custodian: func(kid string) (crypto.SuitePublicKey, uint32, bool) {
				return key.Public(), 2, kid == "custodian-2"
			}},
		answer: HoldingCheck{PolicySerial: 7, PolicySHA256: policy, Sentinel: sid, Custodian: "custodian-2", Nonce: nonce,
			Verifier: tee.NewSimulatedVerifier(standby.PublicKey(), standby.Measurement()), Measurements: []string{hexOf(standby.Measurement())}},
	}
}

// query is the rig's custodian's question, not yet signed.
func (r *holdingRig) query() HoldingQuery {
	return HoldingQuery{
		PolicySerial: r.asked.PolicySerial, PolicySHA256: r.asked.PolicySHA256, Sentinel: r.asked.Sentinel,
		Custodian: "custodian-2", SigningKey: SigningKeyDigest(r.key.Public()), Index: 2,
		Nonce: r.answer.Nonce, At: time.Date(2026, 11, 18, 20, 0, 0, 0, time.UTC),
	}
}

func (r *holdingRig) signed(q HoldingQuery) []byte {
	r.t.Helper()
	q, err := SignHoldingQuery(q, r.key.Public(), r.key.Sign)
	must(r.t, err)
	raw, err := EncodeHoldingQuery(q)
	must(r.t, err)
	return raw
}

// holding is the standby's answer to that question, not yet attested: it
// holds generation 4 whole.
func (r *holdingRig) holding() Holding {
	return Holding{
		PolicySerial: r.answer.PolicySerial, PolicySHA256: r.answer.PolicySHA256, Sentinel: r.answer.Sentinel,
		Custodian: "custodian-2", Nonce: r.answer.Nonce, At: time.Date(2026, 11, 18, 20, 0, 1, 0, time.UTC),
		Whole: &WholeGeneration{Generation: 4, KeyID: genomeKeyID(4), BundleSHA256: strings.Repeat("4", 64)},
	}
}

func (r *holdingRig) said(h Holding) []byte {
	r.t.Helper()
	h, err := AttestHolding(h, r.standby, tee.ProviderSimulated)
	must(r.t, err)
	raw, err := EncodeHolding(h)
	must(r.t, err)
	return raw
}

// A custodian of the policy asks, the standby's chip quotes over the
// answer, and the custodian takes it: the generation, and the measurement
// it was attested at.
func TestHoldingIsAskedAndAnswered(t *testing.T) {
	r := newHoldingRig(t)
	q, err := ParseHoldingQuery(r.signed(r.query()), r.asked)
	must(t, err)
	if q.Schema != HoldingQuerySchema || q.Custodian != "custodian-2" || q.Index != 2 || !bytes.Equal(q.Nonce, r.answer.Nonce) {
		t.Fatalf("the question as the standby read it: %+v", q)
	}

	raw := r.said(r.holding())
	h, m, err := ParseHolding(raw, r.answer)
	must(t, err)
	if h.Schema != HoldingSchema || h.Whole == nil || h.Whole.Generation != 4 || h.Whole.KeyID != genomeKeyID(4) || !bytes.Equal(m, r.standby.Measurement()) {
		t.Fatalf("the answer as the custodian read it: %+v at %x", h, m)
	}
	sum := sha256.Sum256(h.Attestation.Evidence)
	if h.EvidenceSHA256() != hex.EncodeToString(sum[:]) || (Holding{}).EvidenceSHA256() != "" {
		t.Fatalf("the name of the answer's report: %q", h.EvidenceSHA256())
	}

	// A standby that holds no generation whole says so, and is believed.
	none := r.holding()
	none.Whole = nil
	h, _, err = ParseHolding(r.said(none), r.answer)
	must(t, err)
	if h.Whole != nil {
		t.Fatalf("an answer that names no generation was read as %+v", h.Whole)
	}
}

// A question is the policy's custodian's, under its key, or it is none.
func TestHoldingQueryRefusals(t *testing.T) {
	r := newHoldingRig(t)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)

	// What is not signed.
	for name, tc := range map[string]struct {
		edit func(*HoldingQuery)
		want string
	}{
		"no policy":             {func(q *HoldingQuery) { q.PolicySerial = 0 }, "names the policy it is under"},
		"a digest that is none": {func(q *HoldingQuery) { q.PolicySHA256 = "abc" }, "names the policy it is under"},
		"no sentinel":           {func(q *HoldingQuery) { q.Sentinel = "primary" }, "is not a sentinel key id"},
		"no custodian":          {func(q *HoldingQuery) { q.Custodian = "" }, "names its custodian"},
		"a long custodian":      {func(q *HoldingQuery) { q.Custodian = strings.Repeat("c", maxWordCustodian+1) }, "names its custodian"},
		"no signing key":        {func(q *HoldingQuery) { q.SigningKey = "" }, "names its custodian"},
		"index zero":            {func(q *HoldingQuery) { q.Index = 0 }, "an index is 1 to"},
		"an index too high":     {func(q *HoldingQuery) { q.Index = 1 << 20 }, "an index is 1 to"},
		"a short number":        {func(q *HoldingQuery) { q.Nonce = q.Nonce[:tee.NonceMinBytes-1] }, "a question's number is"},
		"a long number":         {func(q *HoldingQuery) { q.Nonce = make([]byte, MaxHoldingNonce+1) }, "a question's number is"},
		"no time":               {func(q *HoldingQuery) { q.At = time.Time{} }, "says when it was asked"},
		"another key's name":    {func(q *HoldingQuery) { q.SigningKey = SigningKeyDigest(other.Public()) }, "the question names the signing key"},
	} {
		q := r.query()
		tc.edit(&q)
		if _, err := SignHoldingQuery(q, r.key.Public(), r.key.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: signed, or refused as %v; want %q", name, err, tc.want)
		}
	}
	if _, err := SignHoldingQuery(r.query(), r.key.Public(), nil); err == nil || !strings.Contains(err.Error(), "is signed under its custodian's key") {
		t.Errorf("a question with nothing to sign it: %v", err)
	}
	failing := func([]byte) ([]byte, error) { return nil, errors.New("the key store is closed") }
	if _, err := SignHoldingQuery(r.query(), r.key.Public(), failing); err == nil || !strings.Contains(err.Error(), "the key store is closed") {
		t.Errorf("a question whose signing failed: %v", err)
	}

	// What the standby does not take.
	good := r.signed(r.query())
	encoded := func(edit func(*HoldingQuery)) []byte {
		q, err := SignHoldingQuery(r.query(), r.key.Public(), r.key.Sign)
		must(t, err)
		edit(&q)
		raw, err := EncodeHoldingQuery(q)
		must(t, err)
		return raw
	}
	otherPolicy, otherSentinel, stranger, otherPlace, otherKey := r.asked, r.asked, r.asked, r.asked, r.asked
	otherPolicy.PolicySerial = 8
	otherSentinel.Sentinel = "sentinel-0123456789abcdef"
	stranger.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return crypto.SuitePublicKey{}, 0, false }
	otherPlace.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return r.key.Public(), 3, true }
	otherKey.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return other.Public(), 2, true }
	for name, tc := range map[string]struct {
		raw   []byte
		check HoldingQueryCheck
		want  string
	}{
		"too long":            {make([]byte, MaxHoldingBytes+1), r.asked, "at most"},
		"not a document":      {[]byte("{"), r.asked, "decode"},
		"more after it":       {append(append([]byte{}, good...), good...), r.asked, "trailing data"},
		"another schema":      {encoded(func(q *HoldingQuery) { q.Schema = WordSchema }), r.asked, "schema"},
		"another policy":      {good, otherPolicy, "is under policy serial 7"},
		"another sentinel":    {good, otherSentinel, "is about the generations of"},
		"no custodian of it":  {good, stranger, "is not a custodian's signing key in this standby's policy"},
		"another place":       {good, otherPlace, "the policy gives that key the place 3"},
		"another signing key": {good, otherKey, "the policy's custodian 2 signs under"},
		"changed after it":    {encoded(func(q *HoldingQuery) { q.Nonce = bytes.Repeat([]byte{0x11}, tee.NonceMinBytes) }), r.asked, "signature does not verify"},
		"not signed":          {encoded(func(q *HoldingQuery) { q.Signature = nil }), r.asked, "signature does not verify"},
	} {
		if _, err := ParseHoldingQuery(tc.raw, tc.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: taken, or refused as %v; want %q", name, err, tc.want)
		}
	}
}

// An answer is the standby's chip's, to this question, or it is none.
func TestHoldingRefusals(t *testing.T) {
	r := newHoldingRig(t)

	// What a standby's chip is not asked to quote.
	for name, tc := range map[string]struct {
		edit func(*Holding)
		want string
	}{
		"no policy":                {func(h *Holding) { h.PolicySHA256 = "" }, "names the policy it is under"},
		"no sentinel":              {func(h *Holding) { h.Sentinel = "" }, "is not a sentinel key id"},
		"no custodian":             {func(h *Holding) { h.Custodian = "" }, "names the custodian that asked"},
		"a long custodian":         {func(h *Holding) { h.Custodian = strings.Repeat("c", maxWordCustodian+1) }, "names the custodian that asked"},
		"a short number":           {func(h *Holding) { h.Nonce = nil }, "carries the question's number"},
		"a long number":            {func(h *Holding) { h.Nonce = make([]byte, MaxHoldingNonce+1) }, "carries the question's number"},
		"no time":                  {func(h *Holding) { h.At = time.Time{} }, "says when it was given"},
		"another generation's key": {func(h *Holding) { h.Whole.KeyID = genomeKeyID(5) }, "as the key of generation 4"},
		"no bundle digest":         {func(h *Holding) { h.Whole.BundleSHA256 = "4" }, "names no bundle digest for generation 4"},
	} {
		h := r.holding()
		tc.edit(&h)
		if _, err := AttestHolding(h, r.standby, tee.ProviderSimulated); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: quoted, or refused as %v; want %q", name, err, tc.want)
		}
	}

	// What the custodian does not take.
	good := r.said(r.holding())
	encoded := func(edit func(*Holding)) []byte {
		h, err := AttestHolding(r.holding(), r.standby, tee.ProviderSimulated)
		must(t, err)
		edit(&h)
		raw, err := EncodeHolding(h)
		must(t, err)
		return raw
	}
	twin, err := tee.NewSimulated([]byte("standby-v1"), bytes.Repeat([]byte{0x45}, 32))
	must(t, err)
	byTwin, err := AttestHolding(r.holding(), twin, tee.ProviderSimulated)
	must(t, err)
	twinRaw, err := EncodeHolding(byTwin)
	must(t, err)
	otherPolicy, otherSentinel, otherAsker, otherNumber, unpinned, noVerifier := r.answer, r.answer, r.answer, r.answer, r.answer, r.answer
	otherPolicy.PolicySHA256 = strings.Repeat("ef", 32)
	otherSentinel.Sentinel = "sentinel-0123456789abcdef"
	otherAsker.Custodian = "custodian-1"
	otherNumber.Nonce = bytes.Repeat([]byte{0x11}, tee.NonceMinBytes)
	unpinned.Measurements = []string{strings.Repeat("00", 32)}
	noVerifier.Verifier = nil
	for name, tc := range map[string]struct {
		raw   []byte
		check HoldingCheck
		want  string
	}{
		"too long":                  {make([]byte, MaxHoldingBytes+1), r.answer, "at most"},
		"not a document":            {[]byte("{"), r.answer, "decode"},
		"another schema":            {encoded(func(h *Holding) { h.Schema = WordSchema }), r.answer, "schema"},
		"a report of no kind":       {encoded(func(h *Holding) { h.Attestation.Kind = "abacus" }), r.answer, "attestation kind"},
		"another policy":            {good, otherPolicy, "is under policy serial 7"},
		"another sentinel":          {good, otherSentinel, "is about the generations of"},
		"to another custodian":      {good, otherAsker, "custodian-1 asked"},
		"to another question":       {good, otherNumber, "does not carry this question's number"},
		"no report":                 {encoded(func(h *Holding) { h.Attestation = nil }), r.answer, ErrUnattested.Error()},
		"nothing to verify it with": {good, noVerifier, "no verifier"},
		"changed after the report":  {encoded(func(h *Holding) { h.Whole.Generation, h.Whole.KeyID = 5, genomeKeyID(5) }), r.answer, "attestation does not verify"},
		"another chip's report":     {twinRaw, r.answer, "attestation does not verify"},
		"a measurement not pinned":  {good, unpinned, "which the policy does not pin for the standby"},
	} {
		if _, _, err := ParseHolding(tc.raw, tc.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: taken, or refused as %v; want %q", name, err, tc.want)
		}
	}
}
