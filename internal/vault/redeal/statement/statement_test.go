// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// machine is one machine as a policy names it: a signing key ID, a place,
// a signing key and a TEE.
type machine struct {
	id    string
	place uint32
	key   *crypto.SigningKey
	chip  *tee.Simulated
}

func newMachine(t *testing.T, id string, place uint32, image string) *machine {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte(image), bytes.Repeat([]byte{byte(place)}, 32))
	require.NoError(t, err)
	return &machine{id: id, place: place, key: key, chip: chip}
}

func (m *machine) maker() Maker {
	return Maker{Place: m.place, Key: m.key.Public(), Sign: m.key.Sign, Producer: m.chip, Kind: tee.ProviderSimulated}
}

// rig is a policy with two custodians and what each holds the other to:
// custodian 2 asks, custodian 3 answers.
type rig struct {
	t        *testing.T
	policy   string
	asker    *machine
	answerer *machine
	n        byte
}

const serial = 7

var at = time.Date(2026, 11, 20, 14, 0, 0, 0, time.UTC)

func newRig(t *testing.T) *rig {
	return &rig{t: t, policy: strings.Repeat("ab", 32),
		asker: newMachine(t, "custodian-2", 2, "custodian-v1"), answerer: newMachine(t, "custodian-3", 3, "custodian-v1")}
}

// question is a question of the asker to the answerer, with a number no
// other question of the rig has.
func (r *rig) question(about string, subject uint32) Question {
	r.t.Helper()
	return r.ask(about, subject, nil)
}

func (r *rig) ask(about string, subject uint32, in *Redealing) Question {
	r.t.Helper()
	r.n++
	q, err := SignQuestion(Question{
		PolicySerial: serial, PolicySHA256: r.policy,
		From: r.asker.id, SigningKey: KeyDigest(r.asker.key.Public()), Place: r.asker.place,
		To: r.answerer.id, About: about, Subject: subject, Redealing: in,
		Number: bytes.Repeat([]byte{r.n}, NumberSize), At: at,
	}, r.asker.key.Public(), r.asker.key.Sign)
	require.NoError(r.t, err)
	return q
}

// replaces is the re-dealing the rig's offers are asked for: custodian 1
// is lost, and the machine of the reserve at that rank takes its place.
// Custodians 2 and 3 deal.
func (r *rig) replaces(rank uint32) Redealing {
	return Redealing{PolicySerial: serial, PolicySHA256: r.policy, Rank: rank,
		From: []Seat{{1, "custodian-1"}, {2, "custodian-2"}, {3, "custodian-3"}},
		To:   []Seat{{1, fmt.Sprintf("reserve-%d", rank)}, {2, "custodian-2"}, {3, "custodian-3"}}}
}

// offerQuestion is the asker's question to the answerer for an offer in
// the replacement by the first machine of the reserve.
func (r *rig) offerQuestion() Question {
	r.t.Helper()
	in := r.replaces(1)
	return r.ask(AboutOffer, 0, &in)
}

func (r *rig) questionCheck() QuestionCheck {
	return QuestionCheck{PolicySerial: serial, PolicySHA256: r.policy, To: r.answerer.id,
		From: r.asker.id, Place: r.asker.place, Key: r.asker.key.Public()}
}

func (r *rig) check(q Question) AnswerCheck {
	return AnswerCheck{Question: q, Check: Check{
		PolicySerial: serial, PolicySHA256: r.policy,
		From: r.answerer.id, Place: r.answerer.place, Key: r.answerer.key.Public(),
		Verifier:     tee.NewSimulatedVerifier(r.answerer.chip.PublicKey(), r.answerer.chip.Measurement()),
		Measurements: []string{hex.EncodeToString(r.answerer.chip.Measurement())},
	}}
}

// asked is the question as the answerer takes it.
func (r *rig) asked(q Question) Question {
	r.t.Helper()
	raw, err := EncodeQuestion(q)
	require.NoError(r.t, err)
	got, err := ParseQuestion(raw, r.questionCheck())
	require.NoError(r.t, err)
	return got
}

// again signs a changed copy of an answer under key, so that what is
// refused is the change and not the signature it broke.
func again(t *testing.T, raw []byte, key *crypto.SigningKey, change func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	change(m)
	delete(m, "signature")
	msg, err := crypto.CanonicalJSON(m)
	require.NoError(t, err)
	sig, err := key.Sign(msg)
	require.NoError(t, err)
	m["signature"] = sig
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return out
}

// deaf is a verifier whose chip maker does not answer.
type deaf struct{}

func (deaf) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, fmt.Errorf("%w: no route to the chip maker", tee.ErrUnreachable)
}

func TestQuestion_IsTheAskersToThisMachine(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	raw, err := EncodeQuestion(q)
	require.NoError(t, err)
	got, err := ParseQuestion(raw, r.questionCheck())
	require.NoError(t, err)
	require.Equal(t, q, got)
	peeked, err := PeekQuestion(raw)
	require.NoError(t, err)
	require.Equal(t, r.asker.id, peeked.From)

	for name, change := range map[string]func(c *QuestionCheck){
		"under another policy's serial": func(c *QuestionCheck) { c.PolicySerial = serial + 1 },
		"under another policy's digest": func(c *QuestionCheck) { c.PolicySHA256 = strings.Repeat("cd", 32) },
		"to another machine":            func(c *QuestionCheck) { c.To = "custodian-1" },
		"of another asker":              func(c *QuestionCheck) { c.From = "custodian-1" },
		"of an asker in another place":  func(c *QuestionCheck) { c.Place = 1 },
		"of an asker with another key":  func(c *QuestionCheck) { c.Key = r.answerer.key.Public() },
	} {
		c := r.questionCheck()
		change(&c)
		_, err := ParseQuestion(raw, c)
		require.Error(t, err, name)
	}

	// signed again by a thief of another key, naming the asker's
	stolen := again(t, raw, r.answerer.key, func(m map[string]any) {})
	_, err = ParseQuestion(stolen, r.questionCheck())
	require.ErrorContains(t, err, "does not verify")
	// under the asker's own signature, and naming another key than the one it is signed under
	misnamed := again(t, raw, r.asker.key, func(m map[string]any) { m["signing_key"] = KeyDigest(r.answerer.key.Public()) })
	_, err = ParseQuestion(misnamed, r.questionCheck())
	require.ErrorContains(t, err, "names the signing key")
	// changed after it was signed
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	m["about"] = AboutLost
	m["subject"] = 1
	changed, err := json.Marshal(m)
	require.NoError(t, err)
	_, err = ParseQuestion(changed, r.questionCheck())
	require.ErrorContains(t, err, "does not verify")

	_, err = ParseQuestion(append(append([]byte{}, raw...), raw...), r.questionCheck())
	require.ErrorIs(t, err, ErrForm)
	_, err = ParseQuestion(bytes.Replace(raw, []byte(`"about"`), []byte(`"more": 1, "about"`), 1), r.questionCheck())
	require.ErrorContains(t, err, "decode")
	_, err = ParseQuestion(bytes.Repeat([]byte(" "), MaxBytes+1), r.questionCheck())
	require.ErrorContains(t, err, "at most")
}

func TestQuestion_ItsForm(t *testing.T) {
	r := newRig(t)
	good := func() Question {
		return Question{PolicySerial: serial, PolicySHA256: r.policy, From: r.asker.id, SigningKey: KeyDigest(r.asker.key.Public()),
			Place: 2, To: r.answerer.id, About: AboutLost, Subject: 1, Number: bytes.Repeat([]byte{9}, NumberSize), At: at}
	}
	_, err := SignQuestion(good(), r.asker.key.Public(), r.asker.key.Sign)
	require.NoError(t, err)
	for name, change := range map[string]func(q *Question){
		"no policy serial":                  func(q *Question) { q.PolicySerial = 0 },
		"a policy digest that is none":      func(q *Question) { q.PolicySHA256 = "ab" },
		"no asker":                          func(q *Question) { q.From = "" },
		"an asker's ID too long":            func(q *Question) { q.From = strings.Repeat("x", MaxMachineID+1) },
		"a signing key that is no digest":   func(q *Question) { q.SigningKey = "zz" },
		"another signing key than the one":  func(q *Question) { q.SigningKey = KeyDigest(r.answerer.key.Public()) },
		"the place zero":                    func(q *Question) { q.Place = 0 },
		"a place above the bound":           func(q *Question) { q.Place = 256 },
		"nobody asked":                      func(q *Question) { q.To = "" },
		"about nothing known":               func(q *Question) { q.About = "share" },
		"about a custodian lost in place 0": func(q *Question) { q.Subject = 0 },
		"about a place above the bound":     func(q *Question) { q.Subject = 256 },
		"a short number":                    func(q *Question) { q.Number = q.Number[:NumberSize-1] },
		"no time":                           func(q *Question) { q.At = time.Time{} },
		"there, and about a custodian":      func(q *Question) { q.About = AboutHere },
		"lost, and in a re-dealing":         func(q *Question) { in := r.replaces(1); q.Redealing = &in },
	} {
		q := good()
		change(&q)
		_, err := SignQuestion(q, r.asker.key.Public(), r.asker.key.Sign)
		require.Error(t, err, name)
	}
	_, err = SignQuestion(good(), r.asker.key.Public(), nil)
	require.Error(t, err, "no signer")

	// A question for an offer names the re-dealing the offer is for: the
	// asker deals in it, and the machine asked is another of its members.
	offer := func() Question {
		q := good()
		in := r.replaces(1)
		q.About, q.Subject, q.Redealing = AboutOffer, 0, &in
		return q
	}
	_, err = SignQuestion(offer(), r.asker.key.Public(), r.asker.key.Sign)
	require.NoError(t, err)
	renewal := r.replaces(1)
	renewal.Rank, renewal.To = 0, renewal.From
	q := offer()
	q.Redealing = &renewal
	_, err = SignQuestion(q, r.asker.key.Public(), r.asker.key.Sign)
	require.NoError(t, err, "in a renewal every custodian deals, and asks every other")
	for name, c := range map[string]struct {
		change func(q *Question)
		says   string
	}{
		"in no re-dealing":                  {func(q *Question) { q.Redealing = nil }, "names the re-dealing the offer is for, and no custodian"},
		"and about a custodian":             {func(q *Question) { q.Subject = 1 }, "names the re-dealing the offer is for, and no custodian"},
		"in a re-dealing that is none":      {func(q *Question) { q.Redealing.Rank = 0 }, "a renewal deals to the set that holds the shares"},
		"in one under another policy":       {func(q *Question) { q.Redealing.PolicySerial++ }, "is under the policy of its re-dealing"},
		"in one under another digest":       {func(q *Question) { q.Redealing.PolicySHA256 = strings.Repeat("cd", 32) }, "is under the policy of its re-dealing"},
		"by the machine that comes in":      {func(q *Question) { q.Place, q.From = 1, "reserve-1" }, "reserve-1 in place 1 does not deal in the re-dealing it asks an offer for"},
		"by a custodian in another's place": {func(q *Question) { q.Place = 3 }, "custodian-2 in place 3 does not deal in the re-dealing it asks an offer for"},
		"by a machine of no place there":    {func(q *Question) { q.Place = 9 }, "custodian-2 in place 9 does not deal"},
		"of the custodian that is lost":     {func(q *Question) { q.To = "custodian-1" }, "custodian-1 is no other member of the set that re-dealing deals to"},
		"of itself":                         {func(q *Question) { q.To = q.From }, "custodian-2 is no other member"},
		"there, and in a re-dealing":        {func(q *Question) { q.About = AboutHere }, "is about no custodian, no re-dealing and no generation"},
		// A key is asked for one generation's envelope (finding A1-5): a
		// question names it by its genome key ID, and a question whether a
		// machine is there, or a custodian lost, names none.
		"for what is no genome key": {func(q *Question) { q.KeyID = "a key" }, `a key is offered for the generation of a genome key, and "a key" is none`},
		"there, and of a generation": {func(q *Question) {
			q.About, q.Redealing, q.KeyID = AboutHere, nil, "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb"
		}, "is about no custodian, no re-dealing and no generation"},
		"lost, and of a generation": {func(q *Question) {
			q.About, q.Subject, q.Redealing, q.KeyID = AboutLost, 1, nil, "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb"
		}, "names no re-dealing and no generation"},
	} {
		q := offer()
		c.change(&q)
		_, err := SignQuestion(q, r.asker.key.Public(), r.asker.key.Sign)
		require.ErrorContains(t, err, c.says, name)
	}
	// A question for the key of one generation, and one for the key of the
	// opening, which names none.
	q = offer()
	q.KeyID = "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb"
	_, err = SignQuestion(q, r.asker.key.Public(), r.asker.key.Sign)
	require.NoError(t, err)
}

// refusals holds an answer that parses to everything a reader holds it to:
// each change to what the reader expects, or to the answer, is refused.
func refusals(t *testing.T, r *rig, q Question, raw []byte, parse func(raw []byte, c AnswerCheck) error) {
	t.Helper()
	require.NoError(t, parse(raw, r.check(q)))
	other := newMachine(t, "custodian-1", 1, "another-image")
	for name, change := range map[string]func(c *AnswerCheck){
		"the reader is under another policy's serial": func(c *AnswerCheck) { c.PolicySerial = serial + 1 },
		"the reader is under another policy's digest": func(c *AnswerCheck) { c.PolicySHA256 = strings.Repeat("cd", 32) },
		"the policy has another machine in the place": func(c *AnswerCheck) { c.From = "custodian-9"; c.Question.To = "custodian-9" },
		"the policy has the machine in another place": func(c *AnswerCheck) { c.Place = 1 },
		"the policy names another key for it":         func(c *AnswerCheck) { c.Key = other.key.Public() },
		"the policy pins another measurement":         func(c *AnswerCheck) { c.Measurements = []string{strings.Repeat("0", 64)} },
		"the policy pins no measurement":              func(c *AnswerCheck) { c.Measurements = nil },
		"the report is held to another chip's key": func(c *AnswerCheck) {
			c.Verifier = tee.NewSimulatedVerifier(other.chip.PublicKey(), r.answerer.chip.Measurement())
		},
		"there is no verifier":                 func(c *AnswerCheck) { c.Verifier = nil },
		"the question was another: its number": func(c *AnswerCheck) { c.Question.Number = bytes.Repeat([]byte{0xee}, NumberSize) },
		"the question was another's":           func(c *AnswerCheck) { c.Question.From = "custodian-1" },
		"the question was to another machine":  func(c *AnswerCheck) { c.Question.To = "custodian-1" },
		"the question was about something else": func(c *AnswerCheck) {
			if c.Question.About == AboutHere {
				c.Question.About = AboutLost
			} else {
				c.Question.About = AboutHere
			}
		},
	} {
		c := r.check(q)
		change(&c)
		require.Error(t, parse(raw, c), name)
	}

	// the chip maker does not answer: the report could not be checked, which is not that it does not check
	c := r.check(q)
	c.Verifier = deaf{}
	err := parse(raw, c)
	require.ErrorIs(t, err, tee.ErrUnreachable)

	// changed and signed again under the machine's own key: what the report binds is no longer what is said
	for name, change := range map[string]func(m map[string]any){
		"the number":       func(m map[string]any) { m["number"] = bytes.Repeat([]byte{0xee}, NumberSize) },
		"who asked":        func(m map[string]any) { m["to"] = "custodian-1" },
		"the time":         func(m map[string]any) { m["at"] = "2026-11-21T00:00:00Z" },
		"the policy":       func(m map[string]any) { m["policy_serial"] = serial + 1 },
		"the place":        func(m map[string]any) { m["place"] = 1 },
		"no report at all": func(m map[string]any) { delete(m, "attestation") },
		"nobody asked":     func(m map[string]any) { m["to"] = "" },
		"a short number":   func(m map[string]any) { m["number"] = bytes.Repeat([]byte{0xee}, NumberSize-1) },
	} {
		err := parse(again(t, raw, r.answerer.key, change), r.check(q))
		require.Error(t, err, name)
		require.NotErrorIs(t, err, tee.ErrUnreachable, name)
	}
	require.ErrorIs(t, parse(again(t, raw, r.answerer.key, func(m map[string]any) { delete(m, "attestation") }), r.check(q)), ErrUnattested)

	// signed again by a thief of another key: the same content, the same report
	require.ErrorContains(t, parse(again(t, raw, r.asker.key, func(map[string]any) {}), r.check(q)), "does not verify")
	// made by a machine of the same image under its own key, and signed again under a stolen one:
	// it names the key it was made under
	twin := again(t, raw, r.answerer.key, func(m map[string]any) { m["signing_key"] = KeyDigest(other.key.Public()) })
	require.ErrorContains(t, parse(twin, r.check(q)), "names the signing key")

	require.ErrorIs(t, parse(append(append([]byte{}, raw...), raw...), r.check(q)), ErrForm)
	require.ErrorContains(t, parse(bytes.Replace(raw, []byte(`"to"`), []byte(`"more": 1, "to"`), 1), r.check(q)), "decode")
}

func TestHere_IsTheAnswerOfThatMachineToThisQuestion(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	raw, err := r.answerer.maker().AnswerHere(r.asked(q), at)
	require.NoError(t, err)
	h, err := ParseHere(raw, r.check(q))
	require.NoError(t, err)
	require.Equal(t, r.answerer.id, h.From)
	require.Equal(t, r.asker.id, h.To)
	require.Equal(t, q.Number, h.Number)
	refusals(t, r, q, raw, func(raw []byte, c AnswerCheck) error { _, err := ParseHere(raw, c); return err })

	// an answer given before is no answer to the next question
	next := r.question(AboutHere, 0)
	_, err = ParseHere(raw, r.check(next))
	require.ErrorContains(t, err, "another question")

	// an answer of another kind is no answer that the machine is there
	lost := r.question(AboutLost, 1)
	rawLost, err := r.answerer.maker().AnswerLost(r.asked(lost), "custodian-1", at)
	require.NoError(t, err)
	c := r.check(lost)
	c.Question.About = AboutHere
	_, err = ParseHere(rawLost, c)
	require.Error(t, err)

	_, err = r.answerer.maker().AnswerHere(lost, at)
	require.Error(t, err, "a question about something else is not answered so")
	m := r.answerer.maker()
	m.Producer = nil
	_, err = m.AnswerHere(q, at)
	require.Error(t, err, "no TEE")
	m = r.answerer.maker()
	m.Sign = nil
	_, err = m.AnswerHere(q, at)
	require.Error(t, err, "no signer")
	m = r.answerer.maker()
	m.Place = 0
	_, err = m.AnswerHere(q, at)
	require.Error(t, err, "no place")
}

func TestLost_IsTheStatementOfThatCustodianAboutThatOne(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutLost, 1)
	raw, err := r.answerer.maker().AnswerLost(r.asked(q), "custodian-1", at)
	require.NoError(t, err)
	l, err := ParseLost(raw, r.check(q), "custodian-1")
	require.NoError(t, err)
	require.EqualValues(t, 1, l.Subject)
	require.Equal(t, "custodian-1", l.SubjectKey)
	refusals(t, r, q, raw, func(raw []byte, c AnswerCheck) error { _, err := ParseLost(raw, c, "custodian-1"); return err })

	_, err = ParseLost(raw, r.check(q), "reserve-1")
	require.ErrorContains(t, err, "the answer is about", "the place is held by another machine by now")
	about2 := r.check(q)
	about2.Question.Subject = 2
	_, err = ParseLost(raw, about2, "custodian-1")
	require.ErrorContains(t, err, "the answer is about")
	next := r.question(AboutLost, 1)
	_, err = ParseLost(raw, r.check(next), "custodian-1")
	require.ErrorContains(t, err, "another question", "a statement made once does not count again")

	// what a custodian does not say
	_, err = r.answerer.maker().AnswerLost(r.asked(r.question(AboutLost, 3)), "custodian-3", at)
	require.ErrorContains(t, err, "of itself")
	_, err = r.answerer.maker().AnswerLost(r.asked(q), "", at)
	require.Error(t, err, "nobody named")
	// signed again as about a place that is none
	for _, place := range []int{0, 256} {
		_, err = ParseLost(again(t, raw, r.answerer.key, func(m map[string]any) { m["subject"] = place }), r.check(q), "custodian-1")
		require.ErrorContains(t, err, "a custodian held lost in place", place)
	}
	_, err = r.answerer.maker().AnswerLost(r.question(AboutHere, 0), "custodian-1", at)
	require.Error(t, err)
}

func TestOffer_IsAKeyOfThatMachineForThisAskerInThisRedealing(t *testing.T) {
	r := newRig(t)
	suite := kms.PolicyForThisProcess().Writes()
	key, err := escrow.GenerateKey(suite)
	require.NoError(t, err)
	q := r.offerQuestion()
	raw, err := r.answerer.maker().AnswerOffer(r.asked(q), key.PublicKey(), at)
	require.NoError(t, err)
	o, offered, err := ParseOffer(raw, r.check(q), suite)
	require.NoError(t, err)
	require.True(t, offered.Equal(key.PublicKey()))
	require.Equal(t, r.replaces(1).ID(), o.Redealing)
	refusals(t, r, q, raw, func(raw []byte, c AnswerCheck) error { _, _, err := ParseOffer(raw, c, suite); return err })

	// in another re-dealing — that of the next machine of the reserve, in
	// the same place —, to another number, or of a weaker suite
	other := r.check(q)
	next := r.replaces(2)
	other.Question.Redealing = &next
	_, _, err = ParseOffer(raw, other, suite)
	require.ErrorContains(t, err, "the offer of custodian-3 is made in another re-dealing than the one it was asked for")
	_, _, err = ParseOffer(raw, r.check(r.offerQuestion()), suite)
	require.ErrorContains(t, err, "another question", "an offer made once is not taken again")
	none := r.check(q)
	none.Question.Redealing = nil
	_, _, err = ParseOffer(raw, none, suite)
	require.ErrorContains(t, err, "the question named no re-dealing")
	// signed again with the re-dealing it names changed: the report no longer binds what is said
	moved := again(t, raw, r.answerer.key, func(m map[string]any) { m["redealing"] = next.ID() })
	_, _, err = ParseOffer(moved, other, suite)
	require.Error(t, err)
	_, _, err = ParseOffer(again(t, raw, r.answerer.key, func(m map[string]any) { m["redealing"] = "the first" }), r.check(q), suite)
	require.ErrorContains(t, err, "names the re-dealing it is made in by a digest")
	foreign := kms.SuiteHPKEP384
	if suite.SameFamily(foreign) {
		foreign = kms.SuiteHPKEX25519
	}
	_, _, err = ParseOffer(raw, r.check(q), foreign)
	require.ErrorContains(t, err, "KEM suite")

	// the key another has put in its place: the report no longer binds what is said
	thief, err := escrow.GenerateKey(suite)
	require.NoError(t, err)
	pemBytes, err := escrow.PublicPEM(thief.PublicKey())
	require.NoError(t, err)
	swapped := again(t, raw, r.answerer.key, func(m map[string]any) { m["key_pem"] = string(pemBytes) })
	_, _, err = ParseOffer(swapped, r.check(q), suite)
	require.Error(t, err)
	require.False(t, errors.Is(err, tee.ErrUnreachable))
	// and a key that is none
	_, _, err = ParseOffer(again(t, raw, r.answerer.key, func(m map[string]any) { m["key_pem"] = "no key" }), r.check(q), suite)
	require.ErrorContains(t, err, "the offer's key")

	_, err = r.answerer.maker().AnswerOffer(r.question(AboutHere, 0), key.PublicKey(), at)
	require.ErrorContains(t, err, "no question for an offer in a re-dealing")
	_, err = r.answerer.maker().AnswerOffer(r.asked(q), escrow.PublicKey{}, at)
	require.Error(t, err, "no key to offer")
	// A machine offers a key only in the seat the re-dealing gives it: not
	// from another place, and not in a re-dealing that seats another there.
	elsewhere := r.answerer.maker()
	elsewhere.Place = 1
	_, err = elsewhere.AnswerOffer(r.asked(q), key.PublicKey(), at)
	require.ErrorContains(t, err, "the re-dealing asked about does not seat custodian-3 in place 1")
	// And only on its chip.
	chipless := r.answerer.maker()
	chipless.Producer = nil
	_, err = chipless.AnswerOffer(r.asked(q), key.PublicKey(), at)
	require.ErrorContains(t, err, "a statement is made on its machine's TEE")
}

// mute is a chip that gives no report.
type mute struct{ tee.Producer }

func (mute) Quote(tee.Nonce) (tee.Evidence, error) {
	return nil, errors.New("the chip gives no report")
}

// A statement is not made when its machine cannot make it its own: its
// chip gives no report, its key does not sign, or it is given another key
// to sign under than the one it names.
func TestStatement_IsNotMadeWhenItsMachineFails(t *testing.T) {
	r := newRig(t)
	q := r.question(AboutHere, 0)
	failing := func([]byte) ([]byte, error) { return nil, errors.New("the key does not sign") }

	m := r.answerer.maker()
	m.Producer = mute{}
	_, err := m.AnswerHere(q, at)
	require.ErrorContains(t, err, "the report of the TEE: the chip gives no report")
	m = r.answerer.maker()
	m.Sign = failing
	_, err = m.AnswerHere(q, at)
	require.ErrorContains(t, err, "statement: sign: the key does not sign")
	m.Sign = nil
	_, err = m.AnswerHere(q, at)
	require.ErrorContains(t, err, "a statement is signed under its machine's key")

	h := &Here{Head: Head{Schema: HereSchema, PolicySerial: serial, PolicySHA256: r.policy, From: r.answerer.id, SigningKey: KeyDigest(r.asker.key.Public()), Place: 3, At: at},
		Asked: Asked{To: r.asker.id, Number: bytes.Repeat([]byte{1}, NumberSize)}}
	require.ErrorContains(t, sign(h, r.answerer.key.Public(), r.answerer.key.Sign), "the statement names the signing key")
	require.ErrorContains(t, sign(&Here{}, r.answerer.key.Public(), r.answerer.key.Sign), "schema", "nothing that is not a statement is signed as one")

	unsigned := Question{PolicySerial: serial, PolicySHA256: r.policy, From: r.asker.id, SigningKey: KeyDigest(r.asker.key.Public()), Place: 2,
		To: r.answerer.id, About: AboutHere, Number: bytes.Repeat([]byte{1}, NumberSize), At: at}
	_, err = SignQuestion(unsigned, r.asker.key.Public(), failing)
	require.ErrorContains(t, err, "sign the question: the key does not sign")

	// A reader that names its policy by what is no digest is told so in full.
	raw, err := r.answerer.maker().AnswerHere(q, at)
	require.NoError(t, err)
	c := r.check(q)
	c.PolicySHA256 = "cd"
	_, err = ParseHere(raw, c)
	require.ErrorContains(t, err, "the reader's is serial 7 (cd)")
}

// The three answers are of three schemas, and none passes for another.
func TestAnswers_OneIsNotAnother(t *testing.T) {
	r := newRig(t)
	suite := kms.PolicyForThisProcess().Writes()
	key, err := escrow.GenerateKey(suite)
	require.NoError(t, err)
	qh, ql, qo := r.question(AboutHere, 0), r.question(AboutLost, 1), r.offerQuestion()
	here, err := r.answerer.maker().AnswerHere(qh, at)
	require.NoError(t, err)
	lost, err := r.answerer.maker().AnswerLost(ql, "custodian-1", at)
	require.NoError(t, err)
	offer, err := r.answerer.maker().AnswerOffer(qo, key.PublicKey(), at)
	require.NoError(t, err)
	as := func(q Question, about string) AnswerCheck {
		c := r.check(q)
		c.Question.About = about
		return c
	}
	_, err = ParseHere(lost, as(ql, AboutHere))
	require.Error(t, err)
	_, err = ParseHere(offer, as(qo, AboutHere))
	require.Error(t, err)
	_, err = ParseLost(here, as(qh, AboutLost), "custodian-1")
	require.Error(t, err)
	_, err = ParseLost(offer, as(qo, AboutLost), "custodian-1")
	require.Error(t, err)
	_, _, err = ParseOffer(here, as(qh, AboutOffer), suite)
	require.Error(t, err)
	_, _, err = ParseOffer(lost, as(ql, AboutOffer), suite)
	require.Error(t, err)
}
