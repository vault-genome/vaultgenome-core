// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// served puts every custodian of the set behind a server of its own, and
// starts each with the endpoints of the others: they ask over HTTP.
func served(t *testing.T, s *set) map[uint32]*httptest.Server {
	t.Helper()
	servers := map[uint32]*httptest.Server{}
	for place, m := range s.machines {
		mux := http.NewServeMux()
		mux.HandleFunc(QuestionPath, func(w http.ResponseWriter, r *http.Request) { m.h.ServeHTTP(w, r) })
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		servers[place], m.endpoint = srv, srv.URL
	}
	for place, m := range s.machines {
		cfg := s.config(place)
		cfg.Ask = HTTP{}
		h, err := New(cfg)
		require.NoError(t, err)
		m.h = h
	}
	return servers
}

func TestHTTP_CustodiansHearEachOtherOverTheWire(t *testing.T) {
	s := newSet(t, 3, 2)
	servers := served(t, s)
	s.rounds(12, 1, 2, 3)
	for place := uint32(1); place <= 3; place++ {
		require.Empty(t, s.lostTo(place))
	}
	// Custodian 1's server is closed: the other two hold it lost, and take
	// the decision over the same wire.
	servers[1].Close()
	s.rounds(8, 2, 3)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, []uint32{1}, s.lostTo(3))
	require.Contains(t, s.machines[2].log.lost(t, 0).Reason, "hearing: ask "+servers[1].URL+QuestionPath)
	d, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, d.Statements, 1)
}

func TestHTTP_ARefusalSaysWhy(t *testing.T) {
	s := newSet(t, 3, 2)
	servers := served(t, s)
	url := servers[1].URL + QuestionPath
	post := func(body []byte) (int, string, http.Header) {
		resp, err := http.Post(url, "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		said, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(said), resp.Header
	}
	asked := s.asks(2, 1, statement.AboutHere, 0, nil)
	status, said, header := post(asked)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "application/json", header.Get("Content-Type"))
	_, err := statement.ParseHere([]byte(said), s.heldTo(2, 1, asked))
	require.NoError(t, err)

	status, said, _ = post(s.asks(2, 1, statement.AboutHere, 0, nil))
	require.Equal(t, http.StatusTooManyRequests, status)
	require.Contains(t, said, "hearing: the asker was answered too recently")
	status, said, _ = post([]byte("is anybody there?"))
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, said, "hearing: the question is not taken")
	status, said, _ = post(s.asks(2, 1, statement.AboutLost, 3, nil))
	require.Equal(t, http.StatusConflict, status)
	require.Contains(t, said, "hearing: this custodian does not hold that custodian lost")
	status, said, _ = post(s.asks(2, 1, statement.AboutOffer, 0, s.renewal))
	require.Equal(t, http.StatusNotFound, status)
	require.Contains(t, said, "hearing: this custodian answers no such question")
	// A question longer than a statement is not read; one of that length
	// is, and is refused for what it says.
	status, said, _ = post(bytes.Repeat([]byte{' '}, statement.MaxBytes+1))
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
	require.Contains(t, said, "a question is at most 65536 bytes")
	status, _, _ = post(bytes.Repeat([]byte{' '}, statement.MaxBytes))
	require.Equal(t, http.StatusForbidden, status)
	// A refusal is cut to what a refusal carries: here it would name a
	// field ten times as long.
	status, said, _ = post([]byte(`{"` + strings.Repeat("y", 10*maxRefusal) + `": 1}`))
	require.Equal(t, http.StatusForbidden, status)
	require.Len(t, said, maxRefusal+1) // and the line's end
	require.Contains(t, said, "unknown field")

	resp, err := http.Get(url)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	require.Equal(t, http.MethodPost, resp.Header.Get("Allow"))

	// The asker is told the status and the reason.
	_, err = HTTP{}.Ask(context.Background(), servers[1].URL+"/", s.asks(2, 1, statement.AboutLost, 3, nil))
	require.ErrorContains(t, err, "answered HTTP 409: hearing: this custodian does not hold that custodian lost")
	_, err = HTTP{Client: servers[1].Client()}.Ask(context.Background(), "://nowhere", nil)
	require.ErrorContains(t, err, "hearing: ask ://nowhere"+QuestionPath)
}

// noQuote is a chip that reports nothing.
type noQuote struct{ tee.Producer }

func (noQuote) Quote(tee.Nonce) (tee.Evidence, error) {
	return nil, shared_errors.Aside(errors.New("the chip is busy"), "; and nothing is kept in /var/lib/vault")
}

func TestHTTP_AnAnswerThatCouldNotBeMadeIsNoRefusal(t *testing.T) {
	s := newSet(t, 3, 2)
	cfg := s.config(1)
	cfg.Chip = noQuote{Producer: s.machines[1].chip}
	var logged bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&logged, nil))
	h, err := New(cfg)
	require.NoError(t, err)
	asks := func(about string, subject uint32) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, QuestionPath, bytes.NewReader(s.asks(2, 1, about, subject, nil))))
		return w
	}
	require.Equal(t, http.StatusConflict, asks(statement.AboutLost, 3).Code)
	require.Empty(t, logged.String(), "a question that is refused is no fault of this custodian's")
	w := asks(statement.AboutHere, 0)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Contains(t, w.Body.String(), "the chip is busy")
	require.NotContains(t, w.Body.String(), "/var/lib", "it is for the machine alone where it keeps its files")

	// The others count it as one that does not answer. Its own log says why it
	// does not, with all of the reason, and at a pace that a log can bear.
	const line = "level=ERROR msg=\"this custodian could not make its answer to another;"
	require.Equal(t, 1, strings.Count(logged.String(), line), logged.String())
	require.Contains(t, logged.String(), "the chip is busy; and nothing is kept in /var/lib/vault")
	for range 4 {
		s.clock.Step(time.Second)
		require.Equal(t, http.StatusInternalServerError, asks(statement.AboutHere, 0).Code)
	}
	require.Equal(t, 3, strings.Count(logged.String(), line), logged.String())
}

func TestHTTP_AnAnswerIsReadNoFurtherThanAStatement(t *testing.T) {
	endless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte{'{'}, 4*statement.MaxBytes))
	}))
	defer endless.Close()
	raw, err := HTTP{}.Ask(context.Background(), endless.URL, []byte("{}"))
	require.NoError(t, err)
	require.Len(t, raw, statement.MaxBytes+1)
	_, err = statement.ParseHere(raw, statement.AnswerCheck{Question: statement.Question{About: statement.AboutHere}})
	require.ErrorContains(t, err, "a statement is at most")

	// Nor is a refusal read further than a refusal goes.
	loud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(bytes.Repeat([]byte{'n', 'o', ' '}, 4*statement.MaxBytes))
	}))
	defer loud.Close()
	_, err = HTTP{}.Ask(context.Background(), loud.URL, []byte("{}"))
	require.ErrorContains(t, err, "answered HTTP 403: no no no")
	require.Less(t, len(err.Error()), 2*maxRefusal)

	// An answer that is cut off is an answer that did not come.
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
	}))
	defer cut.Close()
	_, err = HTTP{}.Ask(context.Background(), cut.URL, []byte("{}"))
	require.ErrorContains(t, err, "hearing: read the answer of "+cut.URL+QuestionPath)
}

// counted counts the lines of a log by their message.
type counted struct {
	slog.Handler
	mu   sync.Mutex
	said map[string]int
}

func (c *counted) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.said[r.Message]++
	return nil
}
func (c *counted) Enabled(context.Context, slog.Level) bool { return true }
func (c *counted) WithAttrs([]slog.Attr) slog.Handler       { return c }
func (c *counted) times(message string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.said[message]
}

func TestRun_AsksAtItsPaceUntilItIsStopped(t *testing.T) {
	const lostAfter = 1200 * time.Millisecond
	s := newSet(t, 3, 2)
	logs := map[uint32]*counted{}
	// The log of custodian 2 cannot be written at first: every append to it
	// is counted.
	var refused atomic.Int64
	full := errors.New("no space left on device")
	broken := atomic.Bool{}
	broken.Store(true)
	for place, m := range s.machines {
		cfg := s.config(place)
		cfg.Clock, cfg.LostAfter = shared_time.NewSystemClock(), lostAfter
		logs[place] = &counted{said: map[string]int{}}
		cfg.Log = slog.New(logs[place])
		if place == 2 {
			journal := cfg.Journal
			cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
				return journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
					return act(events, func(kind audit_event.Kind, payload []byte) error {
						if broken.Load() {
							refused.Add(1)
							return full
						}
						return emit(kind, payload)
					})
				})
			}
		}
		h, err := New(cfg)
		require.NoError(t, err)
		require.Equal(t, lostAfter/6, h.Every())
		m.h = h
	}
	s.goes(1)
	ctx, stop := context.WithCancel(context.Background())
	var running sync.WaitGroup
	for _, place := range []uint32{2, 3} {
		running.Go(func() { s.machines[place].h.Run(ctx) })
	}
	// Custodian 3 comes to hold custodian 1 lost, and goes on hearing
	// custodian 2.
	require.Eventually(t, func() bool { return len(s.lostTo(3)) == 1 }, 30*time.Second, 10*time.Millisecond)
	require.Equal(t, []uint32{1}, s.lostTo(3))
	// Custodian 2 cannot record it: it says so once, however many rounds
	// fail, and holds nobody lost.
	require.Eventually(t, func() bool { return refused.Load() >= 3 }, 30*time.Second, 10*time.Millisecond)
	require.Empty(t, s.lostTo(2))
	require.Equal(t, 1, logs[2].times("this custodian could not record what it hears of the others; it will try again"))
	broken.Store(false)
	require.Eventually(t, func() bool { return len(s.lostTo(2)) == 1 }, 30*time.Second, 10*time.Millisecond)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	stop()
	running.Wait()
	// Stopped, it asks no more.
	s.questions()
	time.Sleep(lostAfter / 2)
	require.Empty(t, s.questions())
}

// A host whose log is another's for a while says so with ErrLater: the
// round is not kept waiting, it is said once and not as an error, and the
// holding is recorded when the log is free.
func TestRun_ALogThatIsNotFreeIsNoTrouble(t *testing.T) {
	const lostAfter = 1200 * time.Millisecond
	s := newSet(t, 3, 2)
	said := &counted{said: map[string]int{}}
	var later atomic.Int64
	busy := atomic.Bool{}
	busy.Store(true)
	cfg := s.config(2)
	cfg.Clock, cfg.LostAfter, cfg.Log = shared_time.NewSystemClock(), lostAfter, slog.New(said)
	cfg.Acts = func(act func() error) error {
		if busy.Load() {
			later.Add(1)
			return fmt.Errorf("%w: a failover has it", ErrLater)
		}
		return act()
	}
	h, err := New(cfg)
	require.NoError(t, err)
	s.machines[2].h = h
	// Custodian 3 answers by the same clock, and custodian 1 is not there.
	other := s.config(3)
	other.Clock, other.LostAfter = shared_time.NewSystemClock(), lostAfter
	s.machines[3].h, err = New(other)
	require.NoError(t, err)
	s.goes(1)
	ctx, stop := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() { h.Run(ctx) })
	require.Eventually(t, func() bool { return later.Load() >= 3 }, 30*time.Second, 10*time.Millisecond)
	require.Empty(t, s.lostTo(2))
	require.Empty(t, s.machines[2].log.kinds())
	require.Equal(t, 1, said.times("what this custodian hears of the others waits for its audit log to be free"))
	require.Zero(t, said.times("this custodian could not record what it hears of the others; it will try again"))
	busy.Store(false)
	require.Eventually(t, func() bool { return len(s.lostTo(2)) == 1 }, 30*time.Second, 10*time.Millisecond)
	stop()
	running.Wait()
}

func TestNew_WhatIsRefused(t *testing.T) {
	cases := map[string]struct {
		change func(s *set, c *Config)
		says   string
	}{
		"no policy":                  {func(_ *set, c *Config) { c.PolicySerial = 0 }, "the policy's serial and digest required"},
		"no digest of the policy":    {func(_ *set, c *Config) { c.PolicySHA256 = "" }, "the policy's serial and digest required"},
		"no signing key":             {func(_ *set, c *Config) { c.Sign = nil }, "signing key, TEE, way to the others, clock and audit log required"},
		"no chip":                    {func(_ *set, c *Config) { c.Chip = nil }, "signing key, TEE, way to the others, clock and audit log required"},
		"no kind of chip":            {func(_ *set, c *Config) { c.ChipKind = "" }, "signing key, TEE, way to the others, clock and audit log required"},
		"no way to the others":       {func(_ *set, c *Config) { c.Ask = nil }, "signing key, TEE, way to the others, clock and audit log required"},
		"no clock":                   {func(_ *set, c *Config) { c.Clock = nil }, "signing key, TEE, way to the others, clock and audit log required"},
		"no audit log":               {func(_ *set, c *Config) { c.Journal = nil }, "signing key, TEE, way to the others, clock and audit log required"},
		"a threshold of one":         {func(_ *set, c *Config) { c.Threshold = 1 }, "a threshold of 1 among 3 custodians"},
		"a threshold above the set":  {func(_ *set, c *Config) { c.Threshold = 4 }, "a threshold of 4 among 3 custodians"},
		"no time":                    {func(_ *set, c *Config) { c.LostAfter = 0 }, "the time after which a custodian is held lost must be positive"},
		"a time too short to pace":   {func(_ *set, c *Config) { c.LostAfter = 5 * time.Nanosecond }, "the pace of the questions and the wait for an answer must be positive"},
		"a negative pace":            {func(_ *set, c *Config) { c.Every = -time.Second }, "the pace of the questions and the wait for an answer must be positive"},
		"a negative wait":            {func(_ *set, c *Config) { c.Timeout = -time.Second }, "the pace of the questions and the wait for an answer must be positive"},
		"a negative pace of answers": {func(_ *set, c *Config) { c.AnswerEvery = -time.Second }, "and the pace of the answers not negative"},
		"rounds too far apart": {func(_ *set, c *Config) { c.Every = lostAfter/6 + time.Nanosecond },
			"a round every 10.000000001s and 10s for an answer: a round, its answers and a decision's take at most half of the 1m0s"},
		"a wait too long": {func(_ *set, c *Config) { c.Timeout = lostAfter/6 + time.Nanosecond }, "take at most half of the 1m0s"},
		"answers slower than the questions": {func(_ *set, c *Config) { c.AnswerEvery = lostAfter / 6 },
			"one answer in 10s to a custodian that asks every 10s: it would be refused at its own pace"},
		"a place that is none":             {func(_ *set, c *Config) { c.Members[0].Place = 0 }, "a custodian in place 0; a place is 1 to 255"},
		"a place above the last":           {func(_ *set, c *Config) { c.Members[0].Place = 256 }, "a custodian in place 256; a place is 1 to 255"},
		"a custodian with no name":         {func(_ *set, c *Config) { c.Members[0].ID = "" }, "custodian 1 is named by a signing key ID of 1 to 128 bytes"},
		"a custodian with a name too long": {func(_ *set, c *Config) { c.Members[0].ID = strings.Repeat("x", statement.MaxMachineID+1) }, "custodian 1 is named by a signing key ID of 1 to 128 bytes"},
		"two custodians in one place":      {func(_ *set, c *Config) { c.Members[2].Place = 1 }, "custodian 1 (custodian-3) has the place or the signing key ID of another"},
		"this custodian's place twice":     {func(_ *set, c *Config) { c.Members[2].Place = 2 }, "custodian 2 (custodian-3) has the place or the signing key ID of another"},
		"two custodians of one name":       {func(_ *set, c *Config) { c.Members[2].ID = "custodian-1" }, "custodian 3 (custodian-1) has the place or the signing key ID of another"},
		"this custodian's name twice":      {func(_ *set, c *Config) { c.Members[2].ID = "custodian-2" }, "custodian 3 (custodian-2) has the place or the signing key ID of another"},
		"a custodian with no endpoint":     {func(_ *set, c *Config) { c.Members[0].Endpoint = "" }, "custodian 1: its endpoint, a verifier for its TEE and the measurements the policy pins for it required"},
		"a custodian with no verifier":     {func(_ *set, c *Config) { c.Members[2].Verifier = nil }, "custodian 3: its endpoint, a verifier"},
		"a custodian with no measurement":  {func(_ *set, c *Config) { c.Members[2].Measurements = nil }, "custodian 3: its endpoint, a verifier"},
		"a place that is not of the set":   {func(_ *set, c *Config) { c.Me = 4 }, "this custodian's place, 4, is none of the set's"},
		"another signing key than the policy's": {func(s *set, c *Config) { c.Key = s.machines[3].key.Public() },
			"the policy names another signing key for custodian-2 than the one this custodian signs under"},
		"a signing key of another suite": {func(_ *set, c *Config) { c.Key.Suite = "ml-dsa-65" },
			"the policy names another signing key for custodian-2 than the one this custodian signs under"},
		"a holding on its log that does not read": {func(s *set, _ *Config) {
			s.machines[2].log.events = []audit_event.AuditEvent{{EventID: "event-1", Kind: audit_event.KindCustodianLost, Payload: []byte("{")}}
		}, "audit event event-1 does not decode"},
		"the end of a holding on its log that does not read": {func(s *set, _ *Config) {
			s.machines[2].log.events = []audit_event.AuditEvent{{EventID: "event-1", Kind: audit_event.KindCustodianHeard, Payload: []byte("{")}}
		}, "audit event event-1 does not decode"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSet(t, 3, 2)
			cfg := s.config(2)
			c.change(s, &cfg)
			var (
				h   *Hearing
				err error
			)
			require.NotPanics(t, func() { h, err = New(cfg) })
			require.ErrorContains(t, err, c.says)
			require.Nil(t, h)
		})
	}
	// What it is given whole, it takes: and this custodian itself needs no
	// endpoint and no verifier of its own chip.
	s := newSet(t, 3, 2)
	cfg := s.config(2)
	cfg.Members[1].Endpoint, cfg.Members[1].Verifier, cfg.Members[1].Measurements = "", nil, nil
	_, err := New(cfg)
	require.NoError(t, err)
	// Other events of its log are none of its business.
	s.machines[2].log.events = []audit_event.AuditEvent{{EventID: "event-1", Kind: audit_event.KindKeyShareHeld, Payload: []byte("{")}}
	_, err = New(s.config(2))
	require.NoError(t, err)
}
