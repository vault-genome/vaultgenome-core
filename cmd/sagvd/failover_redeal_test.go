// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// replacing is the drill of a custodian that comes to replace another:
// custodian 1 is run by the test, hears and answers, and keeps the
// questions for a key posted to it; custodian 3 is not there; the machine
// of the reserve keeps what is posted to it. It returns the policy, the
// two keepers of questions, and how to start the command.
func replacing(t *testing.T, name string) (*failoverFixture, failover.Policy, *neighbour, chan []byte, func() (halt func())) {
	t.Helper()
	return replacingWith(t, name, true, 2)
}

// replacingWith is replacing with custodian 1 there or not, and with the
// policy's time a silent custodian goes before it is held lost.
func replacingWith(t *testing.T, name string, there bool, lostSeconds int64) (*failoverFixture, failover.Policy, *neighbour, chan []byte, func() (halt func())) {
	t.Helper()
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "re-dealings")
	f.write(t, "sagvd.json")
	mine := f.mine(t, 2)
	one, three := newNeighbour(t, 1), newNeighbour(t, 3)
	one.offers = make(chan []byte, 64)
	asked := make(chan []byte, 64)
	reserve := httptest.NewServer(recorded(asked))
	t.Cleanup(reserve.Close)
	policy := f.custodyPolicyWith(t, name, func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		one.named(c, 1)
		three.named(c, 3) // nothing answers at its address
		c.LostSeconds = lostSeconds
		withOneInReserve(t, c)
		c.Reserve[0].Endpoint = reserve.URL
	})
	pol := f.readPolicy(t, policy)
	one.hears(pol, 1)
	if there {
		one.comes()
		t.Cleanup(one.goes)
	}
	hearing, stop := context.WithCancel(context.Background())
	heard := make(chan struct{})
	go func() { defer close(heard); one.h.Run(hearing) }()
	t.Cleanup(func() { stop(); <-heard })
	start := func() func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms",
				"-report", filepath.Join(f.dir, "report.json")})
			done <- err
		}()
		ask(t, http.DefaultClient, "http://"+addr)
		return func() {
			cancel()
			require.NoError(t, <-done)
		}
	}
	return f, pol, one, asked, start
}

// A custodian that holds another lost decides with the others that it is,
// and opens its replacement (ADR 0042, decision 8): the replacement by the
// next machine of the reserve, of the set in force, which every custodian
// that stays comes to alike. It asks every other member of the new set for
// a key — custodian 1, and the machine of the reserve that is to come in —
// under its own signing key, each question naming that replacement.
func TestFailoverCmd_ACustodianOpensTheReplacementOfOneDecidedLost(t *testing.T) {
	_, pol, one, asked, start := replacing(t, "failover-custody-replaced.json")
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	me := pol.Custody.Custodians[1]
	halt := start()
	defer halt()
	for to, posted := range map[string]chan []byte{"custodian-1": one.offers, "reserve-1": asked} {
		select {
		case raw := <-posted:
			q, err := statement.PeekQuestion(raw)
			require.NoError(t, err)
			require.Equal(t, statement.AboutOffer, q.About)
			require.Equal(t, me.SigningKeyID, q.From)
			require.EqualValues(t, 2, q.Place)
			require.Equal(t, to, q.To)
			require.NotNil(t, q.Redealing)
			require.Equal(t, r.ID(), q.Redealing.ID(), "the replacement of custodian three by the first machine of the reserve")
		case <-time.After(60 * time.Second):
			t.Fatalf("%s was never asked for a key: the custodian did not open the replacement of the one it holds lost", to)
		}
	}
}

// While the operator's stop stands, a custodian opens no replacement, and
// asks nobody for a key.
func TestFailoverCmd_UnderTheOperatorsStopNoReplacementIsOpened(t *testing.T) {
	f, _, one, asked, start := replacing(t, "failover-custody-stopped.json")
	writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"})
	halt := start()
	defer halt()
	// Custodian 1 holds custodian 3 lost in two seconds, and so would the
	// command; in four times that, it would have asked.
	require.Eventually(t, func() bool {
		_, err := one.h.Decide(context.Background(), 3)
		return err == nil
	}, 30*time.Second, 100*time.Millisecond, "custodian 1 and the command never decided that custodian 3 is lost")
	select {
	case raw := <-asked:
		t.Fatalf("under the operator's stop the custodian asked the machine of the reserve for a key: %s", raw)
	case raw := <-one.offers:
		t.Fatalf("under the operator's stop the custodian asked custodian 1 for a key: %s", raw)
	case <-time.After(8 * time.Second):
	}
}

// What one custodian holds lost is no decision: with custodian 1 not there,
// the command holds custodians 1 and 3 lost, and opens the replacement of
// neither — nobody makes the threshold with it.
func TestFailoverCmd_OneCustodianAloneOpensNoReplacement(t *testing.T) {
	_, _, _, asked, start := replacingWith(t, "failover-custody-alone.json", false, 2)
	halt := start()
	defer halt()
	select {
	case raw := <-asked:
		t.Fatalf("alone, the custodian asked the machine of the reserve for a key: %s", raw)
	case <-time.After(10 * time.Second):
	}
}

// A custodian that stays, asked for a key in a replacement it has not
// itself decided on, answers with its offer and deals nothing: it asks
// nobody for a key. Custodian 3 answers no one, and is held lost by no one
// within the policy's minute.
func TestFailoverCmd_ACustodianAskedIntoAReplacementItDidNotDecideDealsNothing(t *testing.T) {
	_, pol, one, asked, start := replacingWith(t, "failover-custody-undecided.json", true, 60)
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	halt := start()
	defer halt()
	me := pol.Custody.Custodians[1]
	q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
		SigningKey: statement.KeyDigest(one.key.Public()), Place: 1, To: me.SigningKeyID, About: statement.AboutOffer,
		Redealing: &r, Number: bytes.Repeat([]byte{3}, statement.NumberSize), At: time.Now().UTC()}, one.key.Public(), one.key.Sign)
	require.NoError(t, err)
	question, err := statement.EncodeQuestion(q)
	require.NoError(t, err)
	resp, err := http.Post(me.Endpoint+failover.OfferPath, "application/json", bytes.NewReader(question))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "the custodian answers custodian 1's question for a key")
	select {
	case raw := <-asked:
		t.Fatalf("asked into a replacement it did not decide on, the custodian asked the machine of the reserve for a key: %s", raw)
	case raw := <-one.offers:
		t.Fatalf("asked into a replacement it did not decide on, the custodian asked custodian 1 for a key: %s", raw)
	case <-time.After(8 * time.Second):
	}
}

// Once the tending has ended — on a trigger, or because the watch was
// stopped —, the rounds begin nothing: no stop list is read, no re-dealing
// touched (finding A9-4). The host's re-dealings are none: a touch panics.
func TestCustodianHost_RoundsBeginNothingOnceTheTendingHasEnded(t *testing.T) {
	read := false
	h := &custodianHost{replacing: &failover.Replacements{}, said: map[string]string{}, logger: slog.New(slog.DiscardHandler),
		stopsAll: func() (bool, string, error) { read = true; return false, "", nil }}
	ended, end := context.WithCancel(context.Background())
	end()
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("the rounds went on: %v", p)
			}
		}()
		return h.rounds(ended, nil, nil)
	}()
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, read, "the rounds read the stop list after the tending had ended")
}

// What a round records it records while the custodian tends: once it has
// left the tending — on a trigger —, the re-dealings' journal records
// nothing, and says why; a tending after it records again (finding A9-4).
func TestCustodianHost_ARoundRecordsNothingOnceTheTendingIsLeft(t *testing.T) {
	h := &custodianHost{}
	first := &tending{host: h}
	h.current = first
	recorded := 0
	write := h.redealJournal(func(journalAct) error {
		recorded++
		return nil
	})
	require.NoError(t, write(nil))
	require.Equal(t, 1, recorded)
	first.leave()
	require.ErrorIs(t, write(nil), errLeft)
	require.Equal(t, 1, recorded, "a round recorded after the custodian had left the tending")
	h.mu.Lock()
	h.current = &tending{host: h}
	h.mu.Unlock()
	require.NoError(t, write(nil))
	require.Equal(t, 2, recorded)
}

// The rounds go on only on a stop list that was read and stops nothing: one
// that could not be read is no leave to go on — it stops them, and says
// why —, and the operator's stop stops them. Either way nothing of a
// re-dealing is touched.
func TestCustodianHost_RoundsGoOnlyOnAStopListThatStopsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		stops func() (bool, string, error)
		want  string
	}{
		"a list that could not be read": {func() (bool, string, error) { return false, "", errors.New("list_path: no such file") }, "the operator's stop list could not be read"},
		"the operator's stop":           {func() (bool, string, error) { return true, "operator stop in force", nil }, ""},
	} {
		h := &custodianHost{replacing: &failover.Replacements{}, stopsAll: tc.stops, said: map[string]string{}, logger: slog.New(slog.DiscardHandler)}
		err := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("the rounds went on: %v", p)
				}
			}()
			return h.rounds(context.Background(), nil, nil)
		}()
		if tc.want == "" {
			require.NoError(t, err, name)
		} else {
			require.ErrorContains(t, err, tc.want, name)
		}
	}
}
