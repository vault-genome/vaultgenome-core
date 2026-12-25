// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The word of a turn answers the newest heartbeat its custodian holds of
// the turn's primary, names that primary, and carries the operator's stop
// list whole (ADR 0045, decision 2). It is said anew for each heartbeat
// and for each list, and is the same word while neither changes; while
// the list cannot be read no word is said, and the sentinel that hears
// none halts.
func TestRingKeeper_TheWordAnswersTheHeartbeatNamesThePrimaryAndCarriesTheStop(t *testing.T) {
	r := newRing(t)
	s1, c := r.servers[0], r.custodians[0]
	k := r.turnKeeper(1, 0, 1)
	outbox := r.custodianOutbox(1, 1, 0)
	beat := func(seq uint64) []byte {
		t.Helper()
		s1.heartbeat(t, outbox, seq, time.Now().UTC(), sentinel.StatusWatching, r.under(0))
		h, _, err := sentinel.ReadHeartbeat(outbox, s1.key.Public())
		must(t, err)
		return h.Nonce
	}
	word := func() sentinel.Word {
		t.Helper()
		tend(t, k)
		return wordOf(t, k.Word())
	}

	// What the log has of its words: a line for what is new in one, and none
	// for the heartbeat it answers.
	var log bytes.Buffer
	k.log = slog.New(slog.NewTextHandler(&log, nil))
	lines := func(want int, what string) {
		t.Helper()
		if n := strings.Count(log.String(), `msg="this custodian's word"`); n != want {
			t.Fatalf("after %s the log has %d lines on the custodian's words, want %d:\n%s", what, n, want, log.String())
		}
	}

	// The custodian reads the list of serial 1, which stops nothing.
	first := beat(1)
	w := word()
	if w.Turn == nil || *w.Turn != 0 || w.Primary != 1 || !bytes.Equal(w.Answers, first) || w.Stop == nil || w.Stop.Serial != 1 || w.Stop.StopAll {
		t.Fatalf("the word of turn 0 on server 1: %+v", w)
	}

	// The same heartbeat: the same word. A new one: a new word that
	// answers it.
	said := k.Word()
	if word(); !bytes.Equal(k.Word(), said) {
		t.Fatal("a word was said again for the heartbeat it answers already")
	}
	second := beat(2)
	again := word()
	if again.Seq <= w.Seq || !bytes.Equal(again.Answers, second) {
		t.Fatalf("the word after heartbeat 2: seq %d (was %d), answers %x, want %x", again.Seq, w.Seq, again.Answers, second)
	}
	lines(1, "two heartbeats")

	// A list that stops everything, whole: it verifies under the operator's
	// key as the word carries it.
	c.stop = revocation.List{Serial: 3, StopAll: true, Reason: "an intrusion is being looked into"}
	stopped := word()
	if stopped.Seq <= again.Seq || stopped.Stop == nil || stopped.Stop.Serial != 3 || !stopped.Stop.StopAll || !bytes.Equal(stopped.Answers, second) {
		t.Fatalf("the word under the list of serial 3: %+v", stopped)
	}
	carried, err := json.Marshal(*stopped.Stop)
	must(t, err)
	if _, err := revocation.Parse(carried, r.operator.Public(), r.pol.SigningKeyID); err != nil {
		t.Fatalf("the list the word carries: %v", err)
	}
	lines(2, "a stop list")
	// A word taken back and given again is said again.
	k.giving.Lock()
	k.takeBack()
	k.giving.Unlock()
	if back := word(); back.Seq <= stopped.Seq {
		t.Fatalf("no word was given after the one taken back: %+v", back)
	}
	lines(3, "a word given again")

	// Under no list, a word carries none.
	c.stop = revocation.List{}
	if none := word(); none.Stop != nil || none.Seq <= stopped.Seq {
		t.Fatalf("the word under no list: %+v", none)
	}

	// A list that cannot be read: no word, for a new heartbeat or not.
	said = k.Word()
	k.cfg.Stop = func() (revocation.List, error) { return revocation.List{}, errors.New("the list does not verify") }
	beat(3)
	wantErr(t, "a stop list that cannot be read", k.Tend(context.Background()), "the operator's stop list: the list does not verify")
	if !bytes.Equal(k.Word(), said) {
		t.Fatal("a word was said while the stop list could not be read")
	}
}

// A keeper answers the heartbeat of a sentinel that has sealed nothing yet:
// the sentinel's first generation waits for words that answer its
// heartbeats (ADR 0045, decision 5), and a keeper that waited for that
// generation before it answered would wait for ever.
func TestRingKeeper_AnswersASentinelThatHasSealedNothing(t *testing.T) {
	r := newRing(t)
	s1 := r.servers[0]
	k := r.turnKeeper(1, 0, 1)
	outbox := r.custodianOutbox(1, 1, 0)
	under, now := r.under(0), time.Now().UTC()
	h := sentinel.Heartbeat{Sentinel: s1.id(), Seq: 1, At: now, StartedAt: now, Status: sentinel.StatusWatching, Wires: 1,
		Custody: &sentinel.HeartbeatCustody{PolicySerial: under.serial, PolicySHA256: under.digest, Turn: under.turn, Holders: holders()},
		Nonce:   bytes.Repeat([]byte{0x7e}, sentinel.HeartbeatNonceBytes)}
	h, err := sentinel.AttestHeartbeat(h, s1.watch, tee.ProviderSimulated)
	must(t, err)
	h, err = sentinel.SignHeartbeat(h, s1.key)
	must(t, err)
	raw, err := json.Marshal(h)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(outbox, sentinel.HeartbeatFile), raw, 0o644))
	tend(t, k)
	if w := wordOf(t, k.Word()); w.Turn == nil || *w.Turn != 0 || w.Primary != 1 || !bytes.Equal(w.Answers, h.Nonce) || len(w.Held) != 0 {
		t.Fatalf("the word to a sentinel that has sealed nothing: %+v", w)
	}
}
