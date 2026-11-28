// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// heldTo is what the custodian in the place reader holds an answer of the
// custodian in the place of to: the policy, that custodian, the question.
func (s *set) heldTo(reader, of uint32, question []byte) statement.AnswerCheck {
	s.t.Helper()
	q, err := statement.PeekQuestion(question)
	require.NoError(s.t, err)
	h := s.machines[reader].h
	return h.check(h.peers[of].m, q)
}

func TestAnswer_ACustodianOfTheSetIsToldThatThisOneIsThere(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	question := s.asks(2, 1, statement.AboutHere, 0, nil)
	s.clock.Step(time.Second)
	answer, err := s.machines[1].h.Answer(question)
	require.NoError(t, err)
	here, err := statement.ParseHere(answer, s.heldTo(2, 1, question))
	require.NoError(t, err)
	q, err := statement.PeekQuestion(question)
	require.NoError(t, err)
	require.Equal(t, statement.Head{Schema: statement.HereSchema, PolicySerial: serial, PolicySHA256: policy,
		From: "custodian-1", SigningKey: statement.KeyDigest(s.machines[1].key.Public()), Place: 1, At: s.clock.Now()}, here.Head)
	require.Equal(t, statement.Asked{To: "custodian-2", Number: q.Number}, here.Asked)
	// It is no answer to custodian 3, which did not ask.
	_, err = statement.ParseHere(answer, s.heldTo(3, 1, s.asks(3, 1, statement.AboutHere, 0, nil)))
	require.ErrorContains(t, err, "custodian-3 asked")
}

func TestAnswer_ItSaysThatItHoldsACustodianLostOnlyWhileItDoes(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(7, 3)
	_, err := s.machines[3].h.Answer(s.asks(2, 3, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)
	s.rounds(1, 3)
	question := s.asks(2, 3, statement.AboutLost, 1, nil)
	answer, err := s.machines[3].h.Answer(question)
	require.NoError(t, err)
	lost, err := statement.ParseLost(answer, s.heldTo(2, 3, question), "custodian-1")
	require.NoError(t, err)
	require.Equal(t, "custodian-3", lost.From)
	require.Equal(t, uint32(3), lost.Place)
	require.Equal(t, uint32(1), lost.Subject)
	require.Equal(t, "custodian-1", lost.SubjectKey)
	require.Equal(t, "custodian-2", lost.To)
	// Custodian 1 answers again: custodian 3 says so no more.
	s.comes(1)
	s.rounds(1, 3)
	_, err = s.machines[3].h.Answer(s.asks(2, 3, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)
}

func TestAnswer_WhatIsRefused(t *testing.T) {
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	sign := func(t *testing.T, q statement.Question, key *crypto.SigningKey) []byte {
		q, err := statement.SignQuestion(q, key.Public(), key.Sign)
		require.NoError(t, err)
		raw, err := statement.EncodeQuestion(q)
		require.NoError(t, err)
		return raw
	}
	// A question of custodian 2 to custodian 1, as custodian 2 would make
	// it, for a case to change before it is signed.
	whole := func(s *set) statement.Question {
		return statement.Question{PolicySerial: serial, PolicySHA256: policy, From: "custodian-2", SigningKey: statement.KeyDigest(s.machines[2].key.Public()), Place: 2,
			To: "custodian-1", About: statement.AboutHere, Number: bytes.Repeat([]byte{7}, statement.NumberSize), At: s.clock.Now()}
	}
	cases := map[string]struct {
		question func(t *testing.T, s *set) []byte
		want     error
		says     string
	}{
		"what is no question":                {func(*testing.T, *set) []byte { return []byte("is anybody there?") }, ErrNotTaken, "decode"},
		"a question longer than a statement": {func(*testing.T, *set) []byte { return bytes.Repeat([]byte{' '}, statement.MaxBytes+1) }, ErrNotTaken, "a statement is at most"},
		"of a machine that is no custodian of the set": {func(t *testing.T, s *set) []byte {
			q := whole(s)
			q.From, q.SigningKey = "custodian-9", statement.KeyDigest(stranger.Public())
			return sign(t, q, stranger)
		}, ErrNotTaken, "custodian-9 is no other custodian of this custodian's set"},
		"of this custodian itself": {func(t *testing.T, s *set) []byte { return s.asks(1, 1, statement.AboutHere, 0, nil) }, ErrNotTaken, "custodian-1 is no other custodian"},
		"whether it holds a custodian lost, under a policy of another serial": {func(t *testing.T, s *set) []byte {
			return s.asks(2, 1, statement.AboutLost, 3, func(q *statement.Question) { q.PolicySerial++ })
		}, ErrNotTaken, "the question is under policy serial 8"},
		"whether it holds a custodian lost, under a policy of another digest": {func(t *testing.T, s *set) []byte {
			return s.asks(2, 1, statement.AboutLost, 3, func(q *statement.Question) { q.PolicySHA256 = strings.Repeat("cd", 32) })
		}, ErrNotTaken, "the question is under policy serial 7 (cdcdcdcdcdcd"},
		"to another custodian": {func(t *testing.T, s *set) []byte { return s.asks(2, 3, statement.AboutHere, 0, nil) }, ErrNotTaken, "the question is to custodian-3; this machine is custodian-1"},
		"whether it holds a custodian lost, of a custodian in another place than the policy's": {func(t *testing.T, s *set) []byte {
			return s.asks(2, 1, statement.AboutLost, 3, func(q *statement.Question) { q.Place = 3 })
		}, ErrNotTaken, "the question is of custodian-2 in place 3; the policy's machine there is custodian-2 in place 2"},
		"under a key the policy does not name for its asker": {func(t *testing.T, s *set) []byte {
			q := whole(s)
			q.SigningKey = statement.KeyDigest(stranger.Public())
			return sign(t, q, stranger)
		}, ErrNotTaken, "the policy's custodian-2 signs under"},
		"naming its asker's key, under another's signature": {func(t *testing.T, s *set) []byte {
			return resigned(t, s.asks(2, 1, statement.AboutHere, 0, nil), stranger, func(map[string]any) {})
		}, ErrNotTaken, "the question's signature does not verify under the key of custodian-2"},
		"for a key for its sub-shares":                                {func(t *testing.T, s *set) []byte { return s.asks(2, 1, statement.AboutOffer, 0, s.renewal) }, ErrNotServed, `a question about "offer"`},
		"whether it holds its asker lost":                             {func(t *testing.T, s *set) []byte { return s.asks(2, 1, statement.AboutLost, 2, nil) }, ErrNotTaken, "the custodian in place 2, which is the asker's own"},
		"whether it holds itself lost":                                {func(t *testing.T, s *set) []byte { return s.asks(2, 1, statement.AboutLost, 1, nil) }, ErrNotTaken, "the custodian in place 1, which is the asker's own, this custodian's own"},
		"whether it holds lost a custodian that is none of the set's": {func(t *testing.T, s *set) []byte { return s.asks(2, 1, statement.AboutLost, 9, nil) }, ErrNotTaken, "none of the set's"},
		"whether it holds lost a custodian it hears":                  {func(t *testing.T, s *set) []byte { return s.asks(2, 1, statement.AboutLost, 3, nil) }, ErrNotLost, "the custodian in place 3"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSet(t, 3, 2).startAll()
			s.rounds(1, 1, 2, 3)
			s.clock.Step(time.Second)
			one := s.machines[1].h
			answer, err := one.Answer(c.question(t, s))
			require.ErrorIs(t, err, c.want)
			require.ErrorContains(t, err, c.says)
			require.Nil(t, answer)
			// A refusal is no answer: the asker's next question is not too
			// soon after it.
			_, err = one.Answer(s.asks(2, 1, statement.AboutHere, 0, nil))
			require.NoError(t, err)
		})
	}
}

func TestAnswer_OneAskersQuestionsOfOneKindAreAnsweredAtAPace(t *testing.T) {
	s := newSet(t, 4, 3).startAll()
	one := s.machines[1].h
	ask := func(from uint32, about string, subject uint32) error {
		_, err := one.Answer(s.asks(from, 1, about, subject, nil))
		return err
	}
	require.NoError(t, ask(2, statement.AboutHere, 0))
	// Less than the pace later, the same asker is refused, and another is
	// answered.
	s.clock.Step(time.Second - time.Nanosecond)
	err := ask(2, statement.AboutHere, 0)
	require.ErrorIs(t, err, ErrTooSoon)
	require.ErrorContains(t, err, "custodian 2 was answered 1s ago, and is answered once in 1s")
	require.NoError(t, ask(3, statement.AboutHere, 0))
	// The pace is counted from the answer, not from the refusal.
	s.clock.Step(time.Nanosecond)
	require.NoError(t, ask(2, statement.AboutHere, 0))
	require.ErrorIs(t, ask(3, statement.AboutHere, 0), ErrTooSoon)

	// Questions of another kind, and about another custodian, have a pace
	// of their own.
	s.goes(3)
	s.goes(4)
	s.rounds(8, 1)
	require.Equal(t, []uint32{3, 4}, s.lostTo(1))
	require.NoError(t, ask(2, statement.AboutHere, 0))
	require.NoError(t, ask(2, statement.AboutLost, 3))
	require.NoError(t, ask(2, statement.AboutLost, 4))
	require.ErrorIs(t, ask(2, statement.AboutHere, 0), ErrTooSoon)
	require.ErrorIs(t, ask(2, statement.AboutLost, 3), ErrTooSoon)
	require.ErrorIs(t, ask(2, statement.AboutLost, 4), ErrTooSoon)
}

func TestDecide_TwoCustodiansThatHoldTheThirdLostAreTheDecision(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2, 3)
	held := s.clock.Now()
	s.clock.Step(time.Minute)
	s.questions()
	d, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Equal(t, uint32(1), d.Subject)
	require.Equal(t, "custodian-1", d.SubjectKey)
	require.Equal(t, held, d.Held)
	require.Len(t, d.Statements, 1)
	require.Equal(t, uint32(3), d.Statements[0].Place)
	// Custodian 3 was asked, about custodian 1, and nobody else was.
	require.Equal(t, []sent{{from: 2, to: 3, about: statement.AboutLost, subject: 1}}, s.questions())

	// Whoever holds the policy reads the decision as custodian 2 took it:
	// the question under custodian 2's key, and custodian 3's statement to
	// its number, under custodian 3's key and its chip's report.
	three := s.machines[3]
	q, err := statement.ParseQuestion(d.Statements[0].Question, statement.QuestionCheck{
		PolicySerial: serial, PolicySHA256: policy, To: "custodian-3", From: "custodian-2", Place: 2, Key: s.machines[2].key.Public()})
	require.NoError(t, err)
	lost, err := statement.ParseLost(d.Statements[0].Answer, statement.AnswerCheck{Question: q, Check: statement.Check{
		PolicySerial: serial, PolicySHA256: policy, From: "custodian-3", Place: 3, Key: three.key.Public(),
		Verifier: s.checks[[2]uint32{1, 3}], Measurements: s.machines[1].h.peers[3].m.Measurements,
	}}, "custodian-1")
	require.NoError(t, err)
	require.Equal(t, uint32(1), lost.Subject)
	require.Equal(t, s.clock.Now(), lost.At)

	// Custodian 3 takes the same decision by itself, on custodian 2's
	// statement.
	d3, err := three.h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Equal(t, uint32(2), d3.Statements[0].Place)
}

func TestDecide_OneCustodianAloneDecidesNothing(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	// The way from custodian 2 to custodian 1 is cut; custodian 3 hears it.
	s.cuts(2, 1)
	s.rounds(8, 1, 2, 3)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Empty(t, s.lostTo(3))
	_, err := s.machines[2].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrUndecided)
	require.ErrorContains(t, err, "held lost by this custodian and 0 of the others, and the threshold is 2")
	require.ErrorContains(t, err, "custodian 3: hearing: this custodian does not hold that custodian lost")
	// Nor when the other does not answer at all.
	s.goes(3)
	s.clock.Step(time.Second)
	_, err = s.machines[2].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrUndecided)
	require.ErrorContains(t, err, "custodian 3: no route to host")
}

func TestDecide_ItsOwnHoldingComesFirst(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	// Custodian 3 holds custodian 1 lost; custodian 2 hears it.
	s.cuts(3, 1)
	s.rounds(8, 1, 2, 3)
	require.Equal(t, []uint32{1}, s.lostTo(3))
	require.Empty(t, s.lostTo(2))
	s.questions()
	_, err := s.machines[2].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrNotLost)
	require.NotErrorIs(t, err, ErrUndecided)
	// It asked nobody.
	require.Empty(t, s.questions())
}

func TestDecide_AStatementCountsOnlyToTheNumberOfThisDecision(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2, 3)
	earlier, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	// Custodian 1 comes back to custodian 3 and not to custodian 2; the
	// network shows custodian 2 what custodian 3 stated before.
	s.cuts(2, 1)
	s.comes(1)
	s.rounds(1, 2, 3)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Empty(t, s.lostTo(3))
	s.twists(func(from, to *machine, question, answer []byte, err error) ([]byte, error) {
		if q, perr := statement.PeekQuestion(question); perr == nil && q.About == statement.AboutLost {
			return earlier.Statements[0].Answer, nil
		}
		return answer, err
	})
	_, err = s.machines[2].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrUndecided)
	require.ErrorContains(t, err, "custodian 3: statement: the answer names another number than the question's")
}

func TestDecide_ThreeOfFourTakesTwoStatements(t *testing.T) {
	s := newSet(t, 4, 3).startAll()
	// Custodians 2 and 3 cannot reach custodian 1; custodian 4 hears it.
	s.cuts(2, 1)
	s.cuts(3, 1)
	s.rounds(8, 1, 2, 3, 4)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, []uint32{1}, s.lostTo(3))
	require.Empty(t, s.lostTo(4))
	_, err := s.machines[2].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrUndecided)
	require.ErrorContains(t, err, "held lost by this custodian and 1 of the others, and the threshold is 3")
	require.ErrorContains(t, err, "custodian 4: hearing: this custodian does not hold that custodian lost")

	// Custodian 1 goes: custodian 4 holds it lost too, and three holdings
	// are the decision. The statements are in the order of their places,
	// and the custodian held lost was not asked.
	s.goes(1)
	s.rounds(8, 2, 3, 4)
	require.Equal(t, []uint32{1}, s.lostTo(4))
	s.questions()
	d, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, d.Statements, 2)
	require.Equal(t, uint32(3), d.Statements[0].Place)
	require.Equal(t, uint32(4), d.Statements[1].Place)
	asked := s.questions()
	require.ElementsMatch(t, []sent{{from: 2, to: 3, about: statement.AboutLost, subject: 1}, {from: 2, to: 4, about: statement.AboutLost, subject: 1}}, asked)
}

func TestDecide_WhatIsNotDecided(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2, 3)
	two := s.machines[2].h
	_, err := two.Decide(context.Background(), 9)
	require.ErrorContains(t, err, "no other custodian of the set is in place 9")
	_, err = two.Decide(context.Background(), 2)
	require.ErrorContains(t, err, "no other custodian of the set is in place 2")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = two.Decide(ctx, 1)
	require.ErrorIs(t, err, context.Canceled)
}

// A question is answered once, and in its round (finding A4-6): one the
// custodian answered already — whoever recorded it presents it again — is
// not taken, and one dated more than a round from the custodian's clock,
// either way, is not taken; neither is charged to the asker's pace, so that
// a question recorded once does not keep the asker's own unanswered, and
// the custodian asked silent to it.
func TestAnswer_AQuestionIsTakenOnceAndInItsRound(t *testing.T) {
	s := newSet(t, 4, 3).startAll()
	one := s.machines[1].h
	every := one.cfg.Every
	recorded := s.asks(2, 1, statement.AboutHere, 0, nil)
	_, err := one.Answer(recorded)
	require.NoError(t, err)

	s.clock.Step(2 * one.cfg.AnswerEvery)
	_, err = one.Answer(recorded)
	require.ErrorIs(t, err, ErrNotTaken)
	require.ErrorContains(t, err, "answered already")
	_, err = one.Answer(s.asks(2, 1, statement.AboutHere, 0, nil))
	require.NoError(t, err, "the asker's own question, after a replay of its last")

	s.clock.Step(2 * one.cfg.AnswerEvery)
	for name, at := range map[string]time.Time{"two rounds ago": s.clock.Now().Add(-2 * every), "two rounds ahead": s.clock.Now().Add(2 * every)} {
		_, err := one.Answer(s.asks(2, 1, statement.AboutHere, 0, func(q *statement.Question) { q.At = at.UTC() }))
		require.ErrorIs(t, err, ErrNotTaken, name)
		require.ErrorContains(t, err, "takes a question of the round it is in", name)
	}
	_, err = one.Answer(s.asks(2, 1, statement.AboutHere, 0, func(q *statement.Question) { q.At = s.clock.Now().Add(-every / 2).UTC() }))
	require.NoError(t, err, "a question of this round, its pace not charged by the two before it")
}
