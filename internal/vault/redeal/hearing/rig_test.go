// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// The policy of the rig: a custodian is held lost after a minute, asked
// every ten seconds, and answered once a second.
const (
	serial    = 7
	lostAfter = time.Minute
	every     = lostAfter / 6
)

var (
	policy = strings.Repeat("ab", 32)
	start  = time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)
)

// journal is a custodian's audit log, kept in memory.
type journal struct {
	mu     sync.Mutex
	events []audit_event.AuditEvent
	// broken, while set, is what every append fails with.
	broken error
}

func (j *journal) open(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return act(slices.Clone(j.events), func(kind audit_event.Kind, payload []byte) error {
		if j.broken != nil {
			return j.broken
		}
		j.events = append(j.events, audit_event.AuditEvent{EventID: ids.AuditEventID(fmt.Sprintf("event-%d", len(j.events)+1)), Kind: kind, Payload: payload})
		return nil
	})
}

func (j *journal) breakWith(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.broken = err
}

// kinds are the kinds of the events on the log, in order.
func (j *journal) kinds() []audit_event.Kind {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []audit_event.Kind{}
	for _, e := range j.events {
		out = append(out, e.Kind)
	}
	return out
}

// lost and ended decode the i-th event of the log as a holding, or as the
// end of one.
func (j *journal) lost(t *testing.T, i int) lostPayload {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	require.Less(t, i, len(j.events))
	require.Equal(t, audit_event.KindCustodianLost, j.events[i].Kind)
	var p lostPayload
	require.NoError(t, json.Unmarshal(j.events[i].Payload, &p))
	return p
}

func (j *journal) ended(t *testing.T, i int) heardPayload {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	require.Less(t, i, len(j.events))
	require.Equal(t, audit_event.KindCustodianHeard, j.events[i].Kind)
	var p heardPayload
	require.NoError(t, json.Unmarshal(j.events[i].Payload, &p))
	return p
}

// chipCheck verifies the reports of one custodian's chip for another, and
// can be made unable to reach the chip's maker.
type chipCheck struct {
	tee.Verifier
	deaf atomic.Bool
}

func (c *chipCheck) Verify(ev tee.Evidence, n tee.Nonce) (tee.Measurement, error) {
	if c.deaf.Load() {
		return nil, fmt.Errorf("%w: no route to the chip maker", tee.ErrUnreachable)
	}
	return c.Verifier.Verify(ev, n)
}

// machine is one custodian of the rig.
type machine struct {
	place    uint32
	id       string
	endpoint string
	key      *crypto.SigningKey
	chip     *tee.Simulated
	log      *journal
	h        *Hearing
}

func (m *machine) maker() statement.Maker {
	return statement.Maker{Place: m.place, Key: m.key.Public(), Sign: m.key.Sign, Producer: m.chip, Kind: tee.ProviderSimulated}
}

// sent is one question that went over the wire.
type sent struct {
	from, to uint32
	about    string
	subject  uint32
}

// wire is the network between the custodians.
type wire struct {
	mu    sync.Mutex
	hosts map[string]*machine
	// down are the custodians that answer nobody, and cut the ways that
	// carry nothing: from one custodian to another.
	down map[uint32]bool
	cut  map[[2]uint32]bool
	// twist, when set, is what the network makes of an exchange: it is
	// given the question and what the custodian asked answered.
	twist func(from, to *machine, question, answer []byte, err error) ([]byte, error)
	sent  []sent
}

// line is the wire as one custodian asks over it.
type line struct {
	w    *wire
	from *machine
}

func (l line) Ask(_ context.Context, endpoint string, question []byte) ([]byte, error) {
	w := l.w
	w.mu.Lock()
	to, ok := w.hosts[endpoint]
	gone := !ok || to.h == nil || w.down[to.place] || w.cut[[2]uint32{l.from.place, to.place}]
	twist := w.twist
	if ok {
		if q, err := statement.PeekQuestion(question); err == nil {
			w.sent = append(w.sent, sent{from: l.from.place, to: to.place, about: q.About, subject: q.Subject})
		}
	}
	w.mu.Unlock()
	if gone {
		if twist != nil && ok {
			return twist(l.from, to, question, nil, errors.New("no route to host"))
		}
		return nil, errors.New("no route to host")
	}
	answer, err := to.h.Answer(question)
	if twist != nil {
		return twist(l.from, to, question, answer, err)
	}
	return answer, err
}

// set is a policy's custodians, each with its hearing of the others.
type set struct {
	t         *testing.T
	clock     *shared_time.FakeClock
	wire      *wire
	threshold int
	machines  map[uint32]*machine
	// checks are the verifiers each custodian holds the others' chips to:
	// by who verifies, and whose chip.
	checks map[[2]uint32]*chipCheck
	// lists are the operator's stop lists as each custodian reads them, by
	// place: a custodian started before it has one reads none.
	lists map[uint32]*operatorList
	// asked counts the questions asks makes, so that each has a number of
	// its own, as an asker's has.
	asked int
}

// newSet is a set of n custodians under one policy, with the threshold
// given, all on machines of one image and none started yet.
func newSet(t *testing.T, n, threshold int) *set {
	t.Helper()
	s := &set{t: t, clock: shared_time.NewFakeClock(start), threshold: threshold, machines: map[uint32]*machine{}, checks: map[[2]uint32]*chipCheck{},
		wire: &wire{hosts: map[string]*machine{}, down: map[uint32]bool{}, cut: map[[2]uint32]bool{}}, lists: map[uint32]*operatorList{}}
	for place := uint32(1); place <= uint32(n); place++ {
		key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		require.NoError(t, err)
		chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{byte(place)}, 32))
		require.NoError(t, err)
		m := &machine{place: place, id: fmt.Sprintf("custodian-%d", place), endpoint: fmt.Sprintf("https://custodian-%d.test", place), key: key, chip: chip, log: &journal{}}
		s.machines[place] = m
		s.wire.hosts[m.endpoint] = m
	}
	return s
}

// config is what the custodian in a place is started with.
func (s *set) config(place uint32) Config {
	me := s.machines[place]
	cfg := Config{
		PolicySerial: serial, PolicySHA256: policy, Threshold: s.threshold, LostAfter: lostAfter, Me: place,
		Key: me.key.Public(), Sign: me.key.Sign, Chip: me.chip, ChipKind: tee.ProviderSimulated,
		Ask: line{w: s.wire, from: me}, Clock: s.clock, Journal: me.log.open,
	}
	for p := uint32(1); p <= uint32(len(s.machines)); p++ {
		m := s.machines[p]
		check, ok := s.checks[[2]uint32{place, p}]
		if !ok {
			check = &chipCheck{Verifier: tee.NewSimulatedVerifier(m.chip.PublicKey(), m.chip.Measurement())}
			s.checks[[2]uint32{place, p}] = check
		}
		cfg.Members = append(cfg.Members, Member{Place: p, ID: m.id, Key: m.key.Public(), Endpoint: m.endpoint,
			Verifier: check, Measurements: []string{hex.EncodeToString(m.chip.Measurement())}})
	}
	if l := s.lists[place]; l != nil {
		cfg.Removals = l.read
	}
	return cfg
}

// startAll starts every custodian of the set.
func (s *set) startAll() *set {
	s.t.Helper()
	for place := uint32(1); place <= uint32(len(s.machines)); place++ {
		s.start(place)
	}
	return s
}

// start starts the custodian in a place, or starts it again over the log
// it has.
func (s *set) start(place uint32) *machine {
	s.t.Helper()
	h, err := New(s.config(place))
	require.NoError(s.t, err)
	s.wire.mu.Lock()
	s.machines[place].h = h
	s.wire.mu.Unlock()
	return s.machines[place]
}

// round moves the clock by step and has the custodians in those places
// ask, in that order; it returns what each round came to.
func (s *set) round(step time.Duration, places ...uint32) []error {
	s.t.Helper()
	s.clock.Step(step)
	var errs []error
	for _, place := range places {
		errs = append(errs, s.machines[place].h.Pass(context.Background()))
	}
	return errs
}

// pass is a round that records without trouble.
func (s *set) pass(step time.Duration, places ...uint32) {
	s.t.Helper()
	for _, err := range s.round(step, places...) {
		require.NoError(s.t, err)
	}
}

// rounds is n such rounds at the policy's pace.
func (s *set) rounds(n int, places ...uint32) {
	s.t.Helper()
	for range n {
		s.pass(every, places...)
	}
}

// lostTo are the places the custodian in a place holds lost.
func (s *set) lostTo(place uint32) []uint32 {
	out := []uint32{}
	for _, h := range s.machines[place].h.Lost() {
		out = append(out, h.Place)
	}
	return out
}

// goes takes the custodian in a place off the wire, and comes puts it
// back.
func (s *set) goes(place uint32) {
	s.wire.mu.Lock()
	defer s.wire.mu.Unlock()
	s.wire.down[place] = true
}

func (s *set) comes(place uint32) {
	s.wire.mu.Lock()
	defer s.wire.mu.Unlock()
	delete(s.wire.down, place)
}

// cuts takes away the way from one custodian to another, in that
// direction.
func (s *set) cuts(from, to uint32) {
	s.wire.mu.Lock()
	defer s.wire.mu.Unlock()
	s.wire.cut[[2]uint32{from, to}] = true
}

func (s *set) twists(twist func(from, to *machine, question, answer []byte, err error) ([]byte, error)) {
	s.wire.mu.Lock()
	defer s.wire.mu.Unlock()
	s.wire.twist = twist
}

// questions are the questions that went over the wire, and forgets them.
func (s *set) questions() []sent {
	s.wire.mu.Lock()
	defer s.wire.mu.Unlock()
	out := s.wire.sent
	s.wire.sent = nil
	return out
}

// renewal has a question for an offer name a re-dealing: of the set's
// shares to the set itself, in which every custodian deals.
func (s *set) renewal(q *statement.Question) {
	r := statement.Redealing{PolicySerial: serial, PolicySHA256: policy}
	for place := uint32(1); int(place) <= len(s.machines); place++ {
		r.From = append(r.From, statement.Seat{Place: place, ID: s.machines[place].id})
	}
	r.To = r.From
	q.Redealing = &r
}

// asks is a question of one custodian to another, signed by its asker
// after change has had its way with it, as it goes over the wire.
func (s *set) asks(from, to uint32, about string, subject uint32, change func(q *statement.Question)) []byte {
	s.t.Helper()
	a, b := s.machines[from], s.machines[to]
	s.asked++
	number := make([]byte, statement.NumberSize)
	copy(number, fmt.Sprintf("%d-%d-%s-%d-%d", from, to, about, subject, s.asked))
	q := statement.Question{
		PolicySerial: serial, PolicySHA256: policy, From: a.id, SigningKey: statement.KeyDigest(a.key.Public()), Place: a.place,
		To: b.id, About: about, Subject: subject, Number: number, At: s.clock.Now().UTC(),
	}
	if change != nil {
		change(&q)
	}
	q, err := statement.SignQuestion(q, a.key.Public(), a.key.Sign)
	require.NoError(s.t, err)
	raw, err := statement.EncodeQuestion(q)
	require.NoError(s.t, err)
	return raw
}

// resigned is a signed document with change made to it, signed again
// under key: what is refused is then the change, and not the signature it
// broke.
func resigned(t *testing.T, raw []byte, key *crypto.SigningKey, change func(m map[string]any)) []byte {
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
