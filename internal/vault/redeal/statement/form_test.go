// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// otherForms are bytes that decode to the statement raw decodes to, and are
// written otherwise than raw: what whoever carries a statement can make of
// it without a key of anyone's.
func otherForms(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	var indented bytes.Buffer
	require.NoError(t, json.Indent(&indented, raw, "", "  "))
	schema := []byte(`"schema":"`)
	require.Equal(t, 1, bytes.Count(raw, schema), "the statement names its schema once: %s", raw)
	at := bytes.Index(raw, schema)
	value := raw[at : at+bytes.IndexByte(raw[at+len(schema):], '"')+len(schema)+1]
	out := map[string][]byte{
		"a line feed after it":            append(bytes.Clone(raw), '\n'),
		"a space before it":               append([]byte{' '}, raw...),
		"a space after a comma":           bytes.Replace(raw, []byte(`,"`), []byte(`, "`), 1),
		"indented":                        indented.Bytes(),
		"a member's name with an escape":  bytes.Replace(raw, schema, []byte(`"`+"\\"+`u0073chema":"`), 1),
		"a member said twice, alike":      bytes.Replace(raw, []byte(`{`), append(append([]byte(`{`), value...), ','), 1),
		"a member said twice, the second": bytes.Replace(raw, []byte(`{`), []byte(`{"schema":"another",`), 1),
	}
	for name, other := range out {
		require.NotEqual(t, raw, other, name)
		var a, b any
		require.NoError(t, json.Unmarshal(raw, &a), name)
		require.NoError(t, json.Unmarshal(other, &b), "%s: %s", name, other)
		require.Equal(t, a, b, "%s decodes to another thing than the statement", name)
	}
	return out
}

// A statement goes over the wire, and is kept, in one form: the form its
// signature is over. Bytes that decode to the same statement and are not
// that form are no statement — a question, an answer of each kind, a
// dealing, an opening, an acceptance and the record that a re-dealing is in
// force alike (the last four: TestDealing_WhatIsNotADealing and the tests
// beside it). Whoever carries a statement can put a space into it; were it a
// statement still, it would be a second one to whoever compares the two,
// and an honest dealer's one dealing its second (Twice).
func TestStatement_IsWrittenInOneForm(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	raw, err := EncodeQuestion(q)
	require.NoError(t, err)
	form, err := crypto.CanonicalJSON(q)
	require.NoError(t, err)
	require.Equal(t, form, raw, "a question is written in its canonical form")
	for name, other := range otherForms(t, raw) {
		_, err := ParseQuestion(other, r.questionCheck())
		require.ErrorIs(t, err, ErrForm, name)
		_, err = PeekQuestion(other)
		require.ErrorIs(t, err, ErrForm, "%s, peeked at", name)
	}

	here, err := r.answerer.maker().AnswerHere(r.asked(q), at)
	require.NoError(t, err)
	_, err = ParseHere(here, r.check(q))
	require.NoError(t, err)
	for name, other := range otherForms(t, here) {
		_, err := ParseHere(other, r.check(q))
		require.ErrorIs(t, err, ErrForm, name)
	}
}

// A statement is named by what its maker signed: its bytes without the
// signature. The same statement under a signature made a second time, or
// made over by another hand, has the same name; a statement that says
// anything else has another; and bytes that are no statement are named by
// all of them.
func TestDigest_NamesWhatWasSigned(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	raw, err := EncodeQuestion(q)
	require.NoError(t, err)

	// The same content under another signature: of a thief of another key,
	// which does not verify, and is the same statement to whoever names it.
	other := again(t, raw, r.answerer.key, func(map[string]any) {})
	require.NotEqual(t, raw, other)
	require.Equal(t, Digest(raw), Digest(other), "one statement under two signatures has two names")
	// Another statement: one thing said otherwise.
	said := again(t, raw, r.asker.key, func(m map[string]any) { m["about"] = AboutLost })
	require.NotEqual(t, Digest(raw), Digest(said))
	// The name is of the bytes without the signature, and of nothing else.
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &m))
	delete(m, "signature")
	without, err := json.Marshal(m)
	require.NoError(t, err)
	sum := sha256.Sum256(without)
	require.Equal(t, hex.EncodeToString(sum[:]), Digest(raw))

	// What is no JSON object is named by all its bytes.
	for _, junk := range [][]byte{nil, []byte("junk"), []byte(`["signature"]`), []byte(`{"a":`), []byte(`{"a":1,"signature"`)} {
		sum := sha256.Sum256(junk)
		require.Equal(t, hex.EncodeToString(sum[:]), Digest(junk), "%q", junk)
	}
	// The signature goes with the comma that joined it, wherever it stands.
	for with, want := range map[string]string{
		`{"signature":"x"}`:                 `{}`,
		`{"signature":"x","a":1}`:           `{"a":1}`,
		`{"a":1,"signature":"x"}`:           `{"a":1}`,
		`{"a":1,"signature":"x","z":[2]}`:   `{"a":1,"z":[2]}`,
		`{"a":{"signature":"in"},"b":1}`:    `{"a":{"signature":"in"},"b":1}`,
		`{"a":"signature","signature":"x"}`: `{"a":"signature"}`,
	} {
		require.Equal(t, want, string(unsigned([]byte(with))), with)
	}
}

// A list of things that say nothing is a few bytes each as it comes, and a
// whole thing each once it is decoded and written out again. A statement
// of the greatest length made of such is not decoded: it is refused by the
// length of its list — not by its form, which is found only by writing all
// of it out, and not as its dealer's fault, under nobody's signature. The
// longest list that a statement of any kind holds is read: an opening that
// names as many generations as may be, each held by as many sharings.
func TestStatement_AListOfNothingIsNotDecoded(t *testing.T) {
	x := newReplacement(t)
	of := func(before, unit, after string, limit int) []byte {
		n := (limit - len(before) - len(after)) / (len(unit) + 1)
		raw := before + strings.Repeat(unit+",", n-1) + unit + after
		require.LessOrEqual(t, len(raw), limit)
		require.Greater(t, len(raw), limit-len(unit)-2, "a statement of the greatest length")
		return []byte(raw)
	}
	require.Equal(t, 256, MaxList)
	const long = "statement: a list holds more than its reader takes: more than 256"
	for name, raw := range map[string][]byte{
		"generations":                 of(`{"generations":[`, `{}`, `]}`, MaxDealingBytes),
		"sub-shares of a generation":  of(`{"generations":[{"sub_shares":[`, `{}`, `]}]}`, MaxDealingBytes),
		"commitments of a generation": of(`{"generations":[{"fresh":[`, `""`, `]}]}`, MaxDealingBytes),
		"offers":                      of(`{"offers":[`, `null`, `]}`, MaxDealingBytes),
		"sharings held":               of(`{"holds":[`, `{}`, `]}`, MaxDealingBytes),
		"commitments of a sharing":    of(`{"holds":[{"commitments":[`, `""`, `]}]}`, MaxDealingBytes),
		"the set dealt anew":          of(`{"redealing":{"from":[`, `{}`, `]}}`, MaxDealingBytes),
		"the set dealt to":            of(`{"redealing":{"to":[`, `{}`, `]}}`, MaxDealingBytes),
	} {
		_, err := ParseDealing(raw, x.dealing(2))
		require.ErrorContains(t, err, long, name)
		require.ErrorIs(t, err, safejson.ErrLongList, name)
		require.NotErrorIs(t, err, ErrForm, name)
		require.NotErrorIs(t, err, ErrDealerFault, name)
		_, err = ReadDealing(raw)
		require.ErrorContains(t, err, long, "%s, read as one kept", name)
		require.ErrorContains(t, x.dealing(2).Twice(raw, raw), long, "%s, held to another", name)
	}
	check := RedealingCheck{Check: x.check(2), Redealing: x.r}
	for name, raw := range map[string][]byte{
		"dealings":                    of(`{"dealings":[`, `{}`, `]}`, MaxDealingBytes),
		"generations":                 of(`{"generations":[`, `{}`, `]}`, MaxDealingBytes),
		"commitments of a generation": of(`{"generations":[{"commitments":[`, `""`, `]}]}`, MaxDealingBytes),
	} {
		_, err := ParseAcceptance(raw, check)
		require.ErrorContains(t, err, long, name)
	}
	_, err := ParseInForce(of(`{"acceptances":[`, `{}`, `]}`, MaxBytes), check)
	require.ErrorContains(t, err, long)
	r := newRig(t)
	for name, raw := range map[string][]byte{
		"the set dealt anew": of(`{"redealing":{"from":[`, `{}`, `]}}`, MaxBytes),
		"the set dealt to":   of(`{"redealing":{"to":[`, `{}`, `]}}`, MaxBytes),
	} {
		_, err := ParseQuestion(raw, r.questionCheck())
		require.ErrorContains(t, err, long, name)
		_, err = PeekQuestion(raw)
		require.ErrorContains(t, err, long, "%s, peeked at", name)
	}

	// The longest list a statement holds.
	_, cm, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
	require.NoError(t, err)
	var holds []Holding
	for g := range MaxGenerations {
		for range MaxHeld {
			_, cm, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
			require.NoError(t, err)
			holds = append(holds, Holding{KeyID: bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), uint64(10+g), make([]byte, 32)), Sharing: cm.ID(), Commitments: cm})
		}
	}
	require.Len(t, holds, MaxList)
	raw, err := x.members[2].maker().Open(x.r, x.offers(2), holds, at)
	require.NoError(t, err)
	opening, err := ParseDealing(raw, x.dealing(2))
	require.NoError(t, err)
	require.Equal(t, holds, opening.Holds)
	_, err = x.members[2].maker().Open(x.r, x.offers(2), append(holds, Holding{KeyID: bundle.NewKeyID("sha256:"+strings.Repeat("00", 32), uint64(10+MaxGenerations), make([]byte, 32)), Sharing: cm.ID(), Commitments: cm}), at)
	require.ErrorContains(t, err, "names more generations its dealer holds than 64")
}
