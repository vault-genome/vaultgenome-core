// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

var (
	justLost  = []audit_event.Kind{audit_event.KindCustodianLost}
	lostEnded = []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianHeard}
	lostAgain = []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianHeard, audit_event.KindCustodianLost}
)

func TestHearing_CustodiansThatAnswerAreHeard(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.rounds(20, 1, 2, 3) // more than three times the policy's time
	for place := uint32(1); place <= 3; place++ {
		require.Empty(t, s.lostTo(place))
		require.Empty(t, s.machines[place].log.kinds())
		require.Equal(t, place, s.machines[place].h.Me())
		require.Equal(t, every, s.machines[place].h.Every())
	}
	// Every custodian asked every other, each round, whether it is there,
	// and nothing else.
	asked := s.questions()
	require.Len(t, asked, 20*3*2)
	for _, q := range asked {
		require.Equal(t, statement.AboutHere, q.about)
		require.NotEqual(t, q.from, q.to)
	}
}

func TestHearing_ACustodianSilentForLongerThanThePolicySaysIsHeldLost(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.rounds(1, 1, 2, 3)
	heardAt := s.clock.Now()
	s.goes(1)
	// The first question it does not answer, and those of the minute after
	// it: a minute is not longer than a minute.
	s.rounds(1, 2, 3)
	first := s.clock.Now()
	s.rounds(6, 2, 3)
	require.Equal(t, lostAfter, s.clock.Now().Sub(first))
	for _, place := range []uint32{2, 3} {
		require.Empty(t, s.lostTo(place))
		require.Empty(t, s.machines[place].log.kinds())
	}
	// The next, still unanswered, is asked longer after the first than the
	// policy says.
	s.rounds(1, 2, 3)
	now := s.clock.Now()
	for _, place := range []uint32{2, 3} {
		m := s.machines[place]
		require.Equal(t, []uint32{1}, s.lostTo(place))
		require.Equal(t, justLost, m.log.kinds())
		p := m.log.lost(t, 0)
		require.Contains(t, p.Reason, "no route to host")
		require.Equal(t, lostPayload{
			PolicySerial: serial, PolicySHA256: policy, Index: place, Subject: 1, SubjectKey: "custodian-1", Ground: GroundSilence,
			LostAfterMS: lostAfter.Milliseconds(), UnansweredFrom: first, UnansweredTo: now, Questions: 8, LastHeard: &heardAt, Reason: p.Reason, HeldAt: now,
		}, p)
		require.Equal(t, []Holding{{Place: 1, ID: "custodian-1", Held: now}}, m.h.Lost())
	}
	// It is recorded once, and the two that are left go on hearing each
	// other.
	s.rounds(20, 2, 3)
	for _, place := range []uint32{2, 3} {
		require.Equal(t, []uint32{1}, s.lostTo(place))
		require.Equal(t, justLost, s.machines[place].log.kinds())
	}
}

func TestHearing_TheSilenceIsCountedOverQuestionsItAsked(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(1, 2)
	// Ten times the policy's time without a question of its own, and then
	// one, unanswered: that is not ten times the policy's time of the
	// other's silence.
	s.pass(10*lostAfter, 2)
	resumed := s.clock.Now()
	require.Empty(t, s.lostTo(2))
	s.rounds(6, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	p := s.machines[2].log.lost(t, 0)
	require.Equal(t, resumed, p.UnansweredFrom)
	require.Equal(t, 8, p.Questions)
	require.Nil(t, p.LastHeard)
}

func TestHearing_HalfThePolicysTimeBetweenTwoQuestionsIsNoPause(t *testing.T) {
	// Half the policy's time between two questions: the count goes on.
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(1, 2)
	first := s.clock.Now()
	s.pass(lostAfter/2, 2)
	s.pass(lostAfter/2, 2)
	require.Empty(t, s.lostTo(2))
	s.pass(lostAfter/2, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	p := s.machines[2].log.lost(t, 0)
	require.Equal(t, first, p.UnansweredFrom)
	require.Equal(t, 4, p.Questions)

	// More than half, every time: the count begins again every time, and a
	// custodian that asks so seldom holds nobody lost.
	s = newSet(t, 3, 2).startAll()
	s.goes(1)
	for range 20 {
		s.pass(lostAfter/2+time.Nanosecond, 2)
	}
	require.Empty(t, s.lostTo(2))
	require.Empty(t, s.machines[2].log.kinds())
}

func TestHearing_AnAnswerThatCouldNotBeCheckedIsNeitherHeardNorSilence(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	check := s.checks[[2]uint32{2, 1}]
	// Custodian 1 answers, and custodian 2 cannot reach the maker of its
	// chip. However long that lasts, it is not custodian 1's silence.
	check.deaf.Store(true)
	s.rounds(30, 2)
	require.Empty(t, s.lostTo(2))
	require.Empty(t, s.machines[2].log.kinds())
	// Nor was custodian 1 heard: when it goes, the record of its loss names
	// no answer of it.
	check.deaf.Store(false)
	s.goes(1)
	s.rounds(7, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Nil(t, s.machines[2].log.lost(t, 0).LastHeard)

	// A silence, then an answer that cannot be checked, then a silence: the
	// count begins again after that answer.
	s = newSet(t, 3, 2).startAll()
	check = s.checks[[2]uint32{2, 1}]
	s.goes(1)
	s.rounds(7, 2)
	s.comes(1)
	check.deaf.Store(true)
	s.rounds(1, 2)
	check.deaf.Store(false)
	s.goes(1)
	s.rounds(1, 2)
	again := s.clock.Now()
	s.rounds(6, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	p := s.machines[2].log.lost(t, 0)
	require.Equal(t, again, p.UnansweredFrom)
	require.Equal(t, 8, p.Questions)
}

func TestHearing_AQuestionItCouldNotMakeIsNotTheOthersSilence(t *testing.T) {
	s := newSet(t, 3, 2)
	cfg := s.config(2)
	dry := true
	cfg.Nonce = func(n int) ([]byte, error) {
		if dry {
			return nil, errors.New("no randomness")
		}
		return bytes.Repeat([]byte{byte(s.clock.Now().Unix())}, n), nil
	}
	h, err := New(cfg)
	require.NoError(t, err)
	s.machines[2].h = h
	s.start(1)
	s.start(3)
	s.goes(1)
	s.rounds(30, 2)
	require.Empty(t, s.lostTo(2))
	require.Empty(t, s.questions())
	dry = false
	s.rounds(7, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
}

func TestHearing_WhatIsNoAnswer(t *testing.T) {
	twin, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	elsewhere, err := tee.NewSimulated([]byte("another-image"), bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	peek := func(t *testing.T, question []byte) statement.Question {
		q, err := statement.PeekQuestion(question)
		require.NoError(t, err)
		return q
	}
	cases := map[string]func(t *testing.T, s *set) func(from, to *machine, question, answer []byte, err error) ([]byte, error){
		"nothing comes back": func(*testing.T, *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
				return nil, errors.New("connection reset")
			}
		},
		"what comes back is no statement": func(*testing.T, *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(*machine, *machine, []byte, []byte, error) ([]byte, error) { return []byte("here"), nil }
		},
		"an earlier answer of its own, shown again": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			earlier, err := s.machines[1].h.Answer(s.asks(2, 1, statement.AboutHere, 0, nil))
			require.NoError(t, err)
			return func(*machine, *machine, []byte, []byte, error) ([]byte, error) { return earlier, nil }
		},
		"its answer to another custodian": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			// The network shows custodian 2 what custodian 1 has just answered
			// custodian 3.
			var toThree []byte
			return func(from, _ *machine, _, answer []byte, err error) ([]byte, error) {
				if from.place == 3 {
					toThree = answer
					return answer, err
				}
				require.NotNil(t, toThree)
				return toThree, nil
			}
		},
		"the answer of a machine of its image, under a key of its own": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				maker := to.maker()
				maker.Key, maker.Sign = twin.Public(), twin.Sign
				return maker.AnswerHere(peek(t, question), s.clock.Now())
			}
		},
		"its signing key, on a machine the policy does not pin": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				maker := to.maker()
				maker.Producer = elsewhere
				return maker.AnswerHere(peek(t, question), s.clock.Now())
			}
		},
		"its answer without the report of its chip": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				whole, err := to.maker().AnswerHere(peek(t, question), s.clock.Now())
				require.NoError(t, err)
				return resigned(t, whole, to.key, func(m map[string]any) { delete(m, "attestation") }), nil
			}
		},
		"its answer that names no policy": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				whole, err := to.maker().AnswerHere(peek(t, question), s.clock.Now())
				require.NoError(t, err)
				return resigned(t, whole, to.key, func(m map[string]any) { m["policy_serial"] = 0 }), nil
			}
		},
		"its answer under another policy, with the report of its chip over the one before": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				whole, err := to.maker().AnswerHere(peek(t, question), s.clock.Now())
				require.NoError(t, err)
				return resigned(t, whole, to.key, func(m map[string]any) { m["policy_serial"] = serial + 1 }), nil
			}
		},
		"its statement that it holds a custodian lost": func(t *testing.T, s *set) func(*machine, *machine, []byte, []byte, error) ([]byte, error) {
			return func(_, to *machine, question, _ []byte, _ error) ([]byte, error) {
				q := peek(t, question)
				q.About, q.Subject = statement.AboutLost, 3
				return to.maker().AnswerLost(q, "custodian-3", s.clock.Now())
			}
		},
	}
	for name, twist := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSet(t, 3, 2).startAll()
			made := twist(t, s)
			s.twists(func(from, to *machine, question, answer []byte, err error) ([]byte, error) {
				if to.place != 1 || (from.place != 2 && name != "its answer to another custodian") {
					return answer, err
				}
				return made(from, to, question, answer, err)
			})
			s.rounds(7, 3, 2)
			require.Empty(t, s.lostTo(2))
			s.rounds(1, 3, 2)
			// Custodian 2 holds it lost, and never heard it; custodian 3, to
			// which it answers, hears it.
			require.Equal(t, []uint32{1}, s.lostTo(2))
			p := s.machines[2].log.lost(t, 0)
			require.Nil(t, p.LastHeard)
			require.Equal(t, 8, p.Questions)
			require.Empty(t, s.lostTo(3))
		})
	}
}

func TestHearing_CustodiansUnderTwoPoliciesOfTheOperatorHearEachOther(t *testing.T) {
	// The operator's next policy has reached custodian 1 and not yet the
	// others. It names the same machines, and custodian 1 in another place.
	next := strings.Repeat("ef", 32)
	s := newSet(t, 3, 2)
	said := &counted{said: map[string]int{}}
	cfg := s.config(2)
	cfg.Log = slog.New(said)
	two, err := New(cfg)
	require.NoError(t, err)
	s.machines[2].h = two
	s.start(3)
	// moves starts a custodian again under the next policy.
	moves := func(place uint32) {
		t.Helper()
		cfg := s.config(place)
		cfg.PolicySerial, cfg.PolicySHA256 = serial+1, next
		cfg.Members[0].Place, cfg.Members[2].Place = 3, 1
		cfg.Me = cfg.Members[place-1].Place
		h, err := New(cfg)
		require.NoError(t, err)
		s.machines[place].h = h
	}
	moves(1)
	s.rounds(20, 1, 2, 3)
	for place := uint32(1); place <= 3; place++ {
		require.Empty(t, s.machines[place].h.Lost())
		require.Empty(t, s.machines[place].log.kinds())
	}
	// Custodian 2 says once that custodian 1 is under another policy, and
	// once that it is under its own again, when that is so.
	const another = "a custodian answers under another policy than this custodian's: they hear each other, and decide nothing together until they are under one"
	require.Equal(t, 1, said.times(another))
	// And once that it hears custodian 3, at its first answer.
	require.Equal(t, 1, said.times("this custodian hears a custodian"))
	s.start(1)
	s.rounds(3, 2)
	require.Equal(t, 1, said.times("a custodian answers under this custodian's policy"))
	s.goes(1)
	s.rounds(2, 2)
	s.comes(1)
	s.rounds(2, 2)
	require.Equal(t, 1, said.times("a custodian answers again"))
	require.Equal(t, 1, said.times("a custodian did not answer; it is held lost when it has not answered for longer than the policy says"))
	moves(1)
	s.rounds(3, 1, 2, 3)
	require.Equal(t, 2, said.times(another))
	// Each says the policy it is under itself, and its place under it.
	says := func(answer []byte, err error) (uint64, string, uint32) {
		t.Helper()
		require.NoError(t, err)
		serial, digest, place, ok := under(answer)
		require.True(t, ok)
		return serial, digest, place
	}
	s.clock.Step(time.Second)
	gotSerial, gotDigest, gotPlace := says(s.machines[1].h.Answer(s.asks(2, 1, statement.AboutHere, 0, nil)))
	require.Equal(t, uint64(serial+1), gotSerial)
	require.Equal(t, next, gotDigest)
	require.Equal(t, uint32(3), gotPlace)
	asThree := func(q *statement.Question) { q.PolicySerial, q.PolicySHA256, q.Place = serial+1, next, 3 }
	gotSerial, gotDigest, gotPlace = says(s.machines[2].h.Answer(s.asks(1, 2, statement.AboutHere, 0, asThree)))
	require.Equal(t, uint64(serial), gotSerial)
	require.Equal(t, policy, gotDigest)
	require.Equal(t, uint32(2), gotPlace)

	// What a custodian holds lost it says under its own policy, to a
	// custodian under the same: custodian 3 goes, custodians 1 and 2 both
	// hold it lost, and under two policies they decide nothing.
	s.goes(3)
	s.rounds(8, 1, 2)
	require.Len(t, s.machines[1].h.Lost(), 1)
	require.Equal(t, []uint32{3}, s.lostTo(2))
	_, err = s.machines[1].h.Answer(s.asks(2, 1, statement.AboutLost, 3, nil))
	require.ErrorIs(t, err, ErrNotTaken)
	require.ErrorContains(t, err, "the question is under policy serial 7")
	_, err = s.machines[2].h.Decide(context.Background(), 3)
	require.ErrorIs(t, err, ErrUndecided)
	_, err = s.machines[1].h.Decide(context.Background(), 1)
	require.ErrorIs(t, err, ErrUndecided)
	// The policy reaches custodian 2: under one policy, they decide.
	moves(2)
	s.rounds(8, 1, 2)
	d, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Equal(t, "custodian-3", d.SubjectKey)
	require.Len(t, d.Statements, 1)
}

func TestHearing_TheReasonOnARecordIsBounded(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.twists(func(_, to *machine, _, answer []byte, err error) ([]byte, error) {
		if to.place == 1 {
			return nil, errors.New(strings.Repeat("no ", 10*maxReason))
		}
		return answer, err
	})
	s.rounds(8, 2)
	reason := s.machines[2].log.lost(t, 0).Reason
	require.Equal(t, strings.Repeat("no ", 55)+"n … "+" "+strings.Repeat("no ", 28), reason, "how it begins and how it ends, in 256 bytes")
}

func TestHearing_AHoldingIsOnTheLogBeforeItIsSaid(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	full := errors.New("no space left on device")
	s.machines[2].log.breakWith(full)
	s.rounds(7, 2)
	// The log cannot be written: custodian 2 holds nobody lost, says so to
	// custodian 3 that asks, and tries again at every round.
	for range 3 {
		errs := s.round(every, 2)
		require.ErrorIs(t, errs[0], full)
		require.ErrorContains(t, errs[0], "CUSTODIAN_LOST could not be put on this custodian's audit log")
		require.Empty(t, s.lostTo(2))
		_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
		require.ErrorIs(t, err, ErrNotLost)
	}
	s.machines[2].log.breakWith(nil)
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, justLost, s.machines[2].log.kinds())
	// The record says the silence as it stood when it was made.
	require.Equal(t, 11, s.machines[2].log.lost(t, 0).Questions)
	_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.NoError(t, err)
}

func TestHearing_AnAnswerEndsTheHolding(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	held := s.clock.Now()
	s.comes(1)
	s.rounds(1, 2)
	now := s.clock.Now()
	require.Empty(t, s.lostTo(2))
	require.Equal(t, lostEnded, s.machines[2].log.kinds())
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 1, SubjectKey: "custodian-1",
		LostAt: held, Ground: GroundAnswered, HeardAt: &now, EndedAt: now,
	}, s.machines[2].log.ended(t, 1))
	_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)
	// It is held lost again only by a silence counted anew.
	s.goes(1)
	s.rounds(7, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, lostAgain, s.machines[2].log.kinds())
	require.Equal(t, now, *s.machines[2].log.lost(t, 2).LastHeard)
}

func TestHearing_TheEndOfAHoldingTakesEffectAtOnceAndIsOwedToTheLog(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	// Custodian 1 answers while the log cannot be written: custodian 2
	// holds it lost no longer, at once, and the end stays owed.
	full := errors.New("no space left on device")
	s.machines[2].log.breakWith(full)
	s.comes(1)
	errs := s.round(every, 2)
	require.ErrorIs(t, errs[0], full)
	require.ErrorContains(t, errs[0], "CUSTODIAN_HEARD could not be put on this custodian's audit log")
	require.Empty(t, s.lostTo(2))
	_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)
	require.Equal(t, justLost, s.machines[2].log.kinds())
	// It goes silent again for longer than the policy says, and the log
	// still cannot be written: no new holding before the end of the old.
	s.goes(1)
	for range 10 {
		errs = s.round(every, 2)
		require.ErrorContains(t, errs[0], "CUSTODIAN_HEARD could not be put on this custodian's audit log")
		require.Empty(t, s.lostTo(2))
	}
	s.machines[2].log.breakWith(nil)
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, lostAgain, s.machines[2].log.kinds())
	require.Equal(t, GroundAnswered, s.machines[2].log.ended(t, 1).Ground)
}

func TestHearing_AHoldingDoesNotOutliveTheRun(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	held := s.clock.Now()
	// Custodian 2 is started again, long afterwards, over the log it has.
	s.clock.Step(100 * lostAfter)
	s.start(2)
	require.Empty(t, s.lostTo(2))
	_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)
	// Its first round puts the end of the holding on the log, and it counts
	// custodian 1's silence from its own start.
	s.rounds(1, 2)
	restarted := s.clock.Now()
	require.Empty(t, s.lostTo(2))
	require.Equal(t, lostEnded, s.machines[2].log.kinds())
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 1, SubjectKey: "custodian-1",
		LostAt: held, Ground: GroundRestarted, EndedAt: restarted,
	}, s.machines[2].log.ended(t, 1))
	s.rounds(6, 2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, lostAgain, s.machines[2].log.kinds())
	p := s.machines[2].log.lost(t, 2)
	require.Equal(t, restarted, p.UnansweredFrom)
	require.Nil(t, p.LastHeard)

	// Started again once more: one holding is open on the log, the second,
	// and one end is owed.
	s.start(2)
	s.rounds(1, 2)
	require.Equal(t, append(append([]audit_event.Kind{}, lostAgain...), audit_event.KindCustodianHeard), s.machines[2].log.kinds())
	require.Equal(t, p.HeldAt, s.machines[2].log.ended(t, 3).LostAt)
	// And again, with nothing open: nothing is owed.
	s.start(2)
	s.comes(1)
	s.rounds(3, 2)
	require.Len(t, s.machines[2].log.kinds(), 4)
}

func TestHearing_ALogIsReadAsItIs(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.goes(3)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1, 3}, s.lostTo(2))
	// A log on which a holding of custodian 1 follows another with no end
	// between them — no run of this package writes one — and a holding of
	// custodian 3: started over it, a custodian owes the log one end for
	// each custodian, of the holding that stands last.
	log := s.machines[2].log
	first := log.events[0]
	later := log.lost(t, 0)
	later.HeldAt = later.HeldAt.Add(time.Hour)
	raw, err := json.Marshal(later)
	require.NoError(t, err)
	log.events = append(log.events, audit_event.AuditEvent{EventID: "event-3", Kind: first.Kind, Payload: raw})
	s.start(2)
	s.comes(1)
	s.comes(3)
	s.rounds(1, 2)
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost, audit_event.KindCustodianLost,
		audit_event.KindCustodianHeard, audit_event.KindCustodianHeard}, log.kinds())
	require.Equal(t, uint32(3), log.ended(t, 3).Subject)
	require.Equal(t, uint32(1), log.ended(t, 4).Subject)
	require.Equal(t, later.HeldAt, log.ended(t, 4).LostAt)
}

func TestHearing_AnEndOwedAtTheStartWaitsForTheLog(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(8, 2)
	full := errors.New("no space left on device")
	s.start(2)
	s.machines[2].log.breakWith(full)
	for range 10 {
		errs := s.round(every, 2)
		require.ErrorIs(t, errs[0], full)
		require.Empty(t, s.lostTo(2))
	}
	s.machines[2].log.breakWith(nil)
	s.rounds(1, 2)
	// The end first, then the holding the new run's own count has come to.
	require.Equal(t, lostAgain, s.machines[2].log.kinds())
	require.Equal(t, GroundRestarted, s.machines[2].log.ended(t, 1).Ground)
	require.Equal(t, []uint32{1}, s.lostTo(2))
}

func TestHearing_ARoundCalledOffCountsNothing(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	s.goes(1)
	s.rounds(7, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.clock.Step(every)
	require.ErrorIs(t, s.machines[2].h.Pass(ctx), context.Canceled)
	require.Empty(t, s.lostTo(2))
	// The round after it is the eighth question it did not answer.
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, 8, s.machines[2].log.lost(t, 0).Questions)
}

func TestHearing_WhatALogIsActsOneAtATime(t *testing.T) {
	s := newSet(t, 3, 2)
	cfg := s.config(2)
	acts := 0
	var refuse error
	cfg.Acts = func(act func() error) error {
		acts++
		if refuse != nil {
			return refuse
		}
		return act()
	}
	h, err := New(cfg)
	require.NoError(t, err)
	s.machines[2].h = h
	s.start(1)
	s.start(3)
	s.goes(1)
	s.rounds(7, 2)
	require.Zero(t, acts)
	// A host that lets nothing be recorded: nothing is, and nothing is
	// held.
	refuse = errors.New("the host is busy")
	errs := s.round(every, 2)
	require.ErrorIs(t, errs[0], refuse)
	require.Equal(t, 1, acts)
	require.Empty(t, s.lostTo(2))
	require.Empty(t, s.machines[2].log.kinds())
	refuse = nil
	s.rounds(1, 2)
	require.Equal(t, 2, acts)
	require.Equal(t, []uint32{1}, s.lostTo(2))
}

// A hearing of the set in force after a re-dealing goes on from the
// hearing before it in the same run (Config.Before). Custodian 2 hears 1, 3
// and 4 of four, any three of whom decide. 1 and 3 have been silent long
// enough to be held lost, 4 for less; then 1 answers again while the log is
// not free, and the end of its holding is owed to the log. A re-dealing
// replaces 3 by a machine of the reserve, in place 3, and the hearing of
// the new set takes over: at its first round it puts on the log the end it
// was owed, and ends the holding of 3, as replaced; it counts 4's silence
// on from where the hearing before had it, and holds 4 lost at the round
// that one would have — its record says when the silence began, under the
// hearing before —; and it counts the machine that came in from now. The
// log is not read again: nothing on it is ended twice, and nothing else is
// recorded.
func TestHearing_ANewSetGoesOnFromTheHearingBefore(t *testing.T) {
	s := newSet(t, 4, 3).startAll()
	s.goes(1)
	s.goes(3)
	s.rounds(3, 2)
	s.goes(4)
	fourFrom := s.clock.Now().Add(every)
	rounds := 0
	for ; !slices.Contains(s.lostTo(2), 3); rounds++ {
		require.Less(t, rounds, 20, "custodian 3 was never held lost")
		s.rounds(1, 2)
	}
	held := s.clock.Now()
	require.Equal(t, []uint32{1, 3}, s.lostTo(2))
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost}, s.machines[2].log.kinds())
	// Custodian 1 answers while the log is not free: the end of its holding
	// is owed.
	s.comes(1)
	s.machines[2].log.breakWith(ErrLater)
	for _, err := range s.round(every, 2) {
		require.ErrorIs(t, err, ErrLater)
	}
	answered := s.clock.Now()
	require.Equal(t, []uint32{3}, s.lostTo(2))
	s.machines[2].log.breakWith(nil)
	// The rounds custodian 4 has gone unanswered, and the rounds custodian 3
	// went before it was held lost.
	fourSilent, threeSilent := rounds+1, rounds+3

	// The machine that comes in, in place 3: on the wire, and silent.
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	in := &machine{place: 3, id: "reserve-1", endpoint: "https://reserve-1.test", key: key, chip: chip, log: &journal{}}
	s.wire.mu.Lock()
	s.wire.hosts[in.endpoint] = in
	s.wire.mu.Unlock()
	cfg := s.config(2)
	cfg.Members[2] = Member{Place: 3, ID: in.id, Key: key.Public(), Endpoint: in.endpoint,
		Verifier: &chipCheck{Verifier: tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())}, Measurements: []string{hex.EncodeToString(chip.Measurement())}}
	before := s.machines[2].h

	// What it does not go on from: a hearing under another policy, or
	// another custodian's.
	other := cfg
	other.PolicySerial, other.Before = serial+1, before
	_, err = New(other)
	require.ErrorContains(t, err, "under another policy")
	of1 := s.config(1)
	of1.Members[2], of1.Before = cfg.Members[2], before
	_, err = New(of1)
	require.ErrorContains(t, err, "the hearing before is custodian-2's, and this one custodian-1's")

	cfg.Before = before
	next, err := New(cfg)
	require.NoError(t, err)
	s.wire.mu.Lock()
	s.machines[2].h = next
	s.wire.mu.Unlock()
	require.Empty(t, s.lostTo(2), "the machine replaced is no member, custodian 1 answers, and custodian 4 is not held lost yet")

	// Its first round puts the end it was owed on the log, and ends the
	// holding of 3, as replaced.
	s.rounds(1, 2)
	fourSilent++
	ended := s.clock.Now()
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost, audit_event.KindCustodianHeard, audit_event.KindCustodianHeard},
		s.machines[2].log.kinds())
	one := s.machines[2].log.ended(t, 2)
	require.EqualValues(t, 1, one.Subject)
	require.Equal(t, GroundAnswered, one.Ground)
	require.NotNil(t, one.HeardAt)
	require.Equal(t, answered, *one.HeardAt)
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 3, SubjectKey: "custodian-3",
		LostAt: held, Ground: GroundReplaced, EndedAt: ended,
	}, s.machines[2].log.ended(t, 3))
	// Custodian 4 is held lost at the round custodian 3 was, counted from
	// before the set changed; the machine that came in is not.
	for ; fourSilent < threeSilent; fourSilent++ {
		require.Empty(t, s.lostTo(2), "custodian 4 held lost before it went unanswered as long as custodian 3 did")
		s.rounds(1, 2)
	}
	require.Equal(t, []uint32{4}, s.lostTo(2))
	require.Len(t, s.machines[2].log.kinds(), 5)
	four := s.machines[2].log.lost(t, 4)
	require.EqualValues(t, 4, four.Subject)
	require.Equal(t, fourFrom, four.UnansweredFrom, "the silence of custodian 4 is counted from its first unanswered question, under the hearing before")
	require.Equal(t, threeSilent, four.Questions)
}
