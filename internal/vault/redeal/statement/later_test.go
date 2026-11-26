// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// deafened is the verifier of a machine's TEE once its chip's maker does
// not answer: it verifies nothing. What a report claims it reads as the
// verifier under it does (tee.ClaimerOf): that asks no chip's maker.
type deafened struct{ tee.Verifier }

func (deafened) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, fmt.Errorf("%w: no route to the chip maker", tee.ErrUnreachable)
}

func (d deafened) Unwrap() tee.Verifier { return d.Verifier }

// A statement read long after it was made (Check.Later) is held to its
// maker's signature and to what the report under it claims — the
// measurement it names, over this statement, is one the policy pins —, and
// not to the report's chip maker again (ADR 0042, "What a later reader
// cannot check"; finding A4-5): a reader to whom no chip's maker answers
// holds it, where one that reads it as it is made cannot. What the report
// claims is held all the same: a measurement the policy does not pin, or
// none pinned; a report over another statement, put under the maker's own
// signature; a report of another attestor than the policy pins; a verifier
// that reads no claims, or none — each is refused.
func TestCheck_ALaterReaderHoldsTheReportToWhatItClaims(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	raw, err := r.answerer.maker().AnswerHere(r.asked(q), at)
	require.NoError(t, err)
	later := func(edit func(c *AnswerCheck)) AnswerCheck {
		c := r.check(q)
		c.Later = true
		c.Verifier = deafened{c.Verifier}
		if edit != nil {
			edit(&c)
		}
		return c
	}
	_, err = ParseHere(raw, later(nil))
	require.NoError(t, err, "no chip's maker answers a later reader, and it holds the statement")
	_, err = ParseHere(raw, later(func(c *AnswerCheck) { c.Later = false }))
	require.ErrorIs(t, err, tee.ErrUnreachable, "who reads a statement as it is made asks the chip's maker")

	// The report of the machine's answer to another question, put into this
	// answer and signed again under the machine's own key.
	other := r.question(AboutHere, 0)
	rawOther, err := r.answerer.maker().AnswerHere(r.asked(other), at)
	require.NoError(t, err)
	var made map[string]any
	require.NoError(t, json.Unmarshal(rawOther, &made))
	moved := again(t, raw, r.answerer.key, func(m map[string]any) { m["attestation"] = made["attestation"] })
	stranger := newMachine(t, "custodian-1", 1, "custodian-v1")

	for name, c := range map[string]struct {
		raw   []byte
		check AnswerCheck
		want  string
	}{
		"a measurement the policy does not pin": {raw, later(func(c *AnswerCheck) { c.Measurements = []string{strings.Repeat("5a", 32)} }),
			"which the policy does not pin for it"},
		"no measurement pinned":           {raw, later(func(c *AnswerCheck) { c.Measurements = nil }), "which the policy does not pin for it"},
		"a report over another statement": {moved, later(nil), "claims nothing of this statement"},
		"a report held to another attestor": {raw, later(func(c *AnswerCheck) {
			c.Verifier = deafened{tee.NewSimulatedVerifier(stranger.chip.PublicKey(), r.answerer.chip.Measurement())}
		}), "claims nothing of this statement"},
		"a verifier that reads no claims": {raw, later(func(c *AnswerCheck) { c.Verifier = deaf{} }), "a later reader holds the report to that: " + tee.ErrUnreachable.Error()},
		"no verifier":                     {raw, later(func(c *AnswerCheck) { c.Verifier = nil }), "no verifier for the report"},
		"no report": {again(t, raw, r.answerer.key, func(m map[string]any) { delete(m, "attestation") }), later(nil),
			"carries no report"},
	} {
		_, err := ParseHere(c.raw, c.check)
		require.ErrorContains(t, err, c.want, name)
	}
}
