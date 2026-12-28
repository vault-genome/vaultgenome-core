// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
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
	f, policy, pol, addr, one, asked := toReplace(t, name, there, lostSeconds)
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

// toReplace is what replacingWith's command is started on: the policy, by
// its file and as it reads, the address the command answers at, and who else
// is there.
func toReplace(t *testing.T, name string, there bool, lostSeconds int64) (*failoverFixture, string, failover.Policy, string, *neighbour, chan []byte) {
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
	return f, policy, pol, addr, one, asked
}

// hostOf is the host of that custodian, which tends the primary's chain and
// answers the others; the test takes its rounds itself.
func hostOf(t *testing.T, f *failoverFixture, pol failover.Policy, logged io.Writer) (*custodianHost, *tending) {
	t.Helper()
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	t.Cleanup(func() { mat.Store.Zeroize(); _ = mat.Close() })
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	h, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.NewJSONHandler(logged, nil)))
	require.NoError(t, err)
	require.NoError(t, h.tendPrimary(f.outbox, nil, time.Second))
	require.NoError(t, h.redeal())
	require.NoError(t, h.listen())
	t.Cleanup(h.Close)
	tends := h.tendingNow()
	require.NoError(t, tends.tend(t.Context()))
	return h, tends
}

// What a custodian could not give another for a reason of its own is in its log,
// with the reason, the first few times that it is asked and then once a minute.
func TestCustodianHost_SaysWhatItCouldNotGive(t *testing.T) {
	f, _, pol, _, _, _ := toReplace(t, "failover-custody-not-given.json", true, 60)
	var logged syncBuffer
	h, _ := hostOf(t, f, pol, &logged)
	copies := filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, chainsDir)
	asks := func() (int, string) {
		resp, err := http.Get("http://" + h.Addr() + failover.ChainsPath)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		said, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(said)
	}
	const line = `"level":"ERROR","msg":"this custodian could not give another what it asked for","what":"which chains it keeps a copy of"`
	code, said := asks()
	require.Equal(t, http.StatusOK, code, said)
	require.NotContains(t, logged.String(), line)
	require.NoError(t, os.Rename(copies, copies+".aside"))
	for range 5 {
		code, said = asks()
		require.Equal(t, http.StatusInternalServerError, code, said)
		require.NotContains(t, said, copies)
	}
	require.NoError(t, os.Rename(copies+".aside", copies))
	require.Equal(t, 3, strings.Count(logged.String(), line), "the log of five questions at once: %s", logged.String())
	require.Contains(t, logged.String(), copies)

	// A log that an act has is free again once the act is over: that is no
	// error of the custodian's.
	h.unserved("its board", fmt.Errorf("%w: %w", failover.ErrNoBoardNow, errLogTaken))
	require.Contains(t, logged.String(), `"level":"WARN","msg":"this custodian could not give another what it asked for","what":"its board"`)
	h.unserved("its offer in a re-dealing", errors.New("the chip makes no report"))
	require.Contains(t, logged.String(), `"level":"ERROR","msg":"this custodian could not give another what it asked for","what":"its offer in a re-dealing","err":"the chip makes no report"`)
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

// The operator's stop comes in the middle of a custodian's rounds. Right
// before the custodians would decide that one of them is lost, nothing is
// decided: nobody is asked whether they hold it lost. Right after they have,
// the round that would deal asks nobody for a key. Each time it is said once
// that the stop stands; and once it is lifted, the rounds go on.
func TestCustodianHost_AStopInTheMiddleOfItsRounds(t *testing.T) {
	f, _, pol, _, one, asked := toReplace(t, "failover-custody-stop-in-the-middle.json", true, 1)
	var logged syncBuffer
	h, tends := hostOf(t, f, pol, &logged)
	for who, hearing := range map[string]*hearing.Hearing{"custodian 1": one.h, "custodian 2": h.hearingNow()} {
		require.Eventually(t, func() bool { return len(hearing.Lost()) == 1 }, 30*time.Second, 20*time.Millisecond, "%s never held custodian 3 lost", who)
	}

	serial := uint64(1)
	signs := func(stop bool) {
		serial++
		l := revocation.List{Serial: serial, StopAll: stop}
		if stop {
			l.Reason = "an intrusion is being looked into"
		}
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, l)
	}
	// The stop comes right after the list was read for that time.
	comes, reads := 0, h.stopsAll
	does := func() { signs(true) }
	h.stopsAll = func() (bool, string, error) {
		stopped, why, err := reads()
		if comes--; comes == 0 {
			does()
		}
		return stopped, why, err
	}
	goes := func() {
		t.Helper()
		require.NoError(t, h.rounds(t.Context(), tends, nil))
	}
	// Custodian 1 answers a question that comes too soon after the one before
	// with a refusal: what the rounds are waited for comes with a later one.
	until := func(what string, is func() bool, goes func()) {
		t.Helper()
		for by := time.Now().Add(30 * time.Second); !is(); time.Sleep(100 * time.Millisecond) {
			require.True(t, time.Now().Before(by), what)
			goes()
		}
	}
	says := func(what string) int { return strings.Count(logged.String(), what) }
	const stands, decided = "no re-dealing goes on while the operator's stop stands", "the custodians decided a custodian lost"

	// A list that does not read any more is one that may have stopped.
	comes, does = 1, func() { assert.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.ListPath, []byte("{"), 0o644)) }
	require.ErrorIs(t, h.rounds(t.Context(), tends, nil), failover.ErrStopUnread)
	_, err := h.stands()
	require.ErrorContains(t, err, failover.ErrStopUnread.Error()+": ", "and why comes after it")
	require.Zero(t, says(stands))
	require.Zero(t, one.lost.Load(), "custodian 1 was asked whether it holds another lost")
	signs(false)

	comes, does = 1, func() { signs(true) }
	goes()
	goes()
	require.Zero(t, one.lost.Load(), "custodian 1 was asked whether it holds another lost")
	require.Zero(t, says(decided))
	require.Equal(t, 1, says(stands))
	until("custodian 3 is never decided lost", func() bool { return says(decided) > 0 }, func() {
		signs(false)
		comes = 2
		goes()
	})
	goes()
	require.Equal(t, 2, says(stands))
	require.Empty(t, one.offers)
	require.Empty(t, asked)
	signs(false)
	until("nobody is asked for a key once the stop is lifted", func() bool { return len(one.offers) > 0 && len(asked) > 0 }, func() {
		_ = h.rounds(t.Context(), tends, nil) // custodian 1 keeps no chains to give
	})
	require.Equal(t, 2, says(stands))
}

// A custodian that cannot say what it holds takes no round of a re-dealing: it
// would deal less than it has. It asks nobody, and says why; and so it does
// where the operator's list does not read once the round is under way, or
// after it was ended by the stop.
func TestCustodianHost_NoRoundWhileItCannotSayWhatItHolds(t *testing.T) {
	f, _, pol, _, _, asked := toReplace(t, "failover-custody-unread-store.json", true, 1)
	h, tends := hostOf(t, f, pol, io.Discard)
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	other, err := pol.Replacement(pol.Set(), 1, 1)
	require.NoError(t, err)
	_, err = h.kept.Of(other)
	require.NoError(t, err)
	share := filepath.Join(f.cfg.CrossCloud.Custody.RedealingsDir, other.ID(), "share-"+strings.Repeat("0", 20)+"-"+strings.Repeat("ab", 8)+".json")
	require.NoError(t, os.WriteFile(share, []byte("{"), 0o600))
	require.ErrorContains(t, h.round(t.Context(), tends, r, nil), "kept: "+filepath.Base(share))
	require.Empty(t, asked)
	require.NoError(t, os.Remove(share))
	list, err := os.ReadFile(f.cfg.CrossCloud.OperatorStop.ListPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.ListPath, []byte("{"), 0o644))
	require.ErrorIs(t, h.round(t.Context(), tends, r, nil), failover.ErrStopUnread)
	require.Empty(t, asked)
	require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.ListPath, list, 0o644))
	_ = h.round(t.Context(), tends, r, nil) // custodian 1 keeps no chains to give
	require.NotEmpty(t, asked)

	writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"})
	require.NoError(t, h.round(t.Context(), tends, r, nil), "that the stop stands is no fault of the round")
	h.stopsAll = func() (bool, string, error) { return false, "", errors.New("the disk is gone") }
	require.EqualError(t, h.round(t.Context(), tends, r, nil), failover.ErrStopUnread.Error()+": the disk is gone")
}
