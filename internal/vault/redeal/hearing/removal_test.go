// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// operatorList is the operator's stop list as one custodian reads it: the
// list, or what reading it fails with.
type operatorList struct {
	mu   sync.Mutex
	list Removals
	err  error
}

func (o *operatorList) read() (Removals, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return Removals{}, o.err
	}
	list := o.list
	list.Of = slices.Clone(list.Of)
	return list, nil
}

// listed is the operator's stop list of that serial and those removals,
// its digest made of both.
func listed(serial uint64, of ...Removal) Removals {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d %v", serial, of))
	return Removals{Serial: serial, SHA256: hex.EncodeToString(sum[:]), KeyID: "operator-1", KeySHA256: fmt.Sprintf("the key of list %d", serial), Of: of}
}

// named is that list as a record names it.
func named(l Removals) *removalRef {
	return &removalRef{ListSerial: l.Serial, ListSHA256: l.SHA256, ListKeyID: l.KeyID, ListKeySHA256: l.KeySHA256}
}

// reads puts the operator's stop list to the custodians in those places,
// and cannotRead has reading it fail with err; to every custodian of the
// set when no place is named. A custodian started before it reads it does
// not.
func (s *set) reads(l Removals, places ...uint32) { s.putList(l, nil, places) }

func (s *set) cannotRead(err error, places ...uint32) { s.putList(Removals{}, err, places) }

func (s *set) putList(l Removals, err error, places []uint32) {
	if len(places) == 0 {
		for place := uint32(1); int(place) <= len(s.machines); place++ {
			places = append(places, place)
		}
	}
	for _, place := range places {
		o := s.lists[place]
		if o == nil {
			o = &operatorList{}
			s.lists[place] = o
		}
		o.mu.Lock()
		o.list, o.err = l, err
		o.mu.Unlock()
	}
}

// removal is the operator's removal of the custodian in a place, under the
// rig's policy.
func (s *set) removal(place uint32) Removal {
	return Removal{PolicySerial: serial, PolicySHA256: policy, Place: place, ID: s.machines[place].id}
}

// startCounted starts the custodian in a place, its log counted.
func (s *set) startCounted(place uint32) *counted {
	s.t.Helper()
	said := &counted{said: map[string]int{}}
	cfg := s.config(place)
	cfg.Log = slog.New(said)
	s.use(place, cfg)
	return said
}

// use starts the custodian in a place with cfg.
func (s *set) use(place uint32, cfg Config) *Hearing {
	s.t.Helper()
	h, err := New(cfg)
	require.NoError(s.t, err)
	s.wire.mu.Lock()
	s.machines[place].h = h
	s.wire.mu.Unlock()
	return h
}

// fields are the names of the fields of the i-th record on the log, in
// order.
func (j *journal) fields(t *testing.T, i int) []string {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	require.Less(t, i, len(j.events))
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(j.events[i].Payload, &m))
	return slices.Sorted(maps.Keys(m))
}

// The operator removes custodian 1, which answers as it always did. Each
// custodian that reads the removal records that it holds custodian 1 lost
// on it, and holds it so however often custodian 1 answers; the two of
// them decide that it is lost. Custodian 1 holds nobody lost on its own
// removal, and says once that it is removed.
func TestRemoval_TheOperatorsRemovalHoldsACustodianThatAnswersLost(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1))
	one, two := s.startCounted(1), s.startCounted(2)
	s.start(3)
	s.rounds(2, 1, 2, 3)
	require.Empty(t, s.lostTo(2))

	list := listed(2, s.removal(1))
	s.reads(list)
	s.rounds(1, 1, 2, 3)
	held := s.clock.Now()
	for _, place := range []uint32{2, 3} {
		require.Equal(t, []uint32{1}, s.lostTo(place))
		require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost}, s.machines[place].log.kinds())
		require.Equal(t, lostPayload{
			PolicySerial: serial, PolicySHA256: policy, Index: place, Subject: 1, SubjectKey: "custodian-1",
			Ground: GroundOperator, Removal: named(list), HeldAt: held,
		}, s.machines[place].log.lost(t, 0))
	}
	require.Empty(t, s.lostTo(1), "the custodian removed holds nobody lost on its own removal")
	require.Empty(t, s.machines[1].log.kinds())

	s.rounds(12, 1, 2, 3)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, []uint32{1}, s.lostTo(3))
	require.Len(t, s.machines[2].log.kinds(), 1, "an answer ends no holding on a removal")
	require.Len(t, s.machines[3].log.kinds(), 1, "an answer ends no holding on a removal")

	d, err := s.machines[2].h.Decide(context.Background(), 1)
	require.NoError(t, err)
	require.Equal(t, held, d.Held)
	require.Len(t, d.Statements, 1)
	require.EqualValues(t, 3, d.Statements[0].Place)

	require.Equal(t, 1, one.times("the operator's stop list removes this custodian: the others hold it lost, and replace it"))
	require.Equal(t, 1, two.times("this custodian holds a custodian lost: the operator's stop list removes it"))
	require.Equal(t, 1, two.times("a custodian the operator removed answers; this custodian holds it lost all the same, on the removal"))
}

// A removal is of a custodian's own policy, named by its serial and its
// digest both, and of the machine its set has in that place, named by its
// signing key ID: anything else removes nobody.
func TestRemoval_ARemovalOfAnotherPolicyPlaceOrMachineRemovesNobody(t *testing.T) {
	s := newSet(t, 3, 2)
	of := func(change func(r *Removal)) Removal {
		r := s.removal(1)
		change(&r)
		return r
	}
	s.reads(listed(1,
		of(func(r *Removal) { r.PolicySerial = serial + 1 }),
		of(func(r *Removal) { r.PolicySHA256 = strings.Repeat("cd", 32) }),
		of(func(r *Removal) { r.ID = "reserve-1" }),   // the machine that comes into place 1
		of(func(r *Removal) { r.ID = "custodian-2" }), // custodian 2, named in place 1
		of(func(r *Removal) { r.Place = 4 }),          // a place the set does not have
	))
	s.startAll()
	s.rounds(4, 1, 2, 3)
	for place := uint32(1); place <= 3; place++ {
		require.Empty(t, s.lostTo(place))
		require.Empty(t, s.machines[place].log.kinds())
	}
}

// A record of a holding on a removal names the list it stands on, and has
// none of the fields of a holding on silence; a record of silence names no
// list; the end of a holding a newer list withdraws names that list.
func TestRemoval_TheRecordsOfAHoldingOnARemoval(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1))
	s.startAll()
	s.goes(3)
	s.rounds(8, 2)
	require.Equal(t, []uint32{3}, s.lostTo(2))
	s.reads(listed(2, s.removal(1)))
	s.rounds(1, 2)
	s.reads(listed(3))
	s.rounds(1, 2)
	log := s.machines[2].log
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost, audit_event.KindCustodianHeard}, log.kinds())
	require.Equal(t, []string{"ground", "held_at", "index", "lost_after_ms", "policy_serial", "policy_sha256", "questions", "reason", "subject", "subject_key", "unanswered_from", "unanswered_to"},
		log.fields(t, 0), "a holding on silence, as it was recorded before removals")
	require.Equal(t, []string{"ground", "held_at", "index", "policy_serial", "policy_sha256", "removal", "subject", "subject_key"}, log.fields(t, 1))
	require.Equal(t, []string{"ended_at", "ground", "index", "lost_at", "policy_serial", "policy_sha256", "removal", "subject", "subject_key"}, log.fields(t, 2))
	withdrawn := log.ended(t, 2)
	require.Equal(t, GroundWithdrawn, withdrawn.Ground)
	require.Equal(t, named(listed(3)), withdrawn.Removal)
	require.Nil(t, withdrawn.HeardAt)
	var raw map[string]json.RawMessage
	log.mu.Lock()
	require.NoError(t, json.Unmarshal(log.events[1].Payload, &raw))
	log.mu.Unlock()
	var ref map[string]any
	require.NoError(t, json.Unmarshal(raw["removal"], &ref))
	require.Equal(t, map[string]any{"list_serial": float64(2), "list_sha256": listed(2, s.removal(1)).SHA256, "list_key_id": "operator-1", "list_key_sha256": "the key of list 2"}, ref)
}

// A newer list that no longer removes the machine ends the holding, and
// the end names that list; the custodian then says it does not hold the
// machine lost. A list after it that removes the machine again holds it
// lost again.
func TestRemoval_ANewerListThatNoLongerRemovesItEndsTheHolding(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1, s.removal(1)))
	s.startAll()
	s.rounds(1, 2)
	held := s.clock.Now()
	require.Equal(t, []uint32{1}, s.lostTo(2))

	s.reads(listed(2))
	s.rounds(1, 2)
	ended := s.clock.Now()
	require.Empty(t, s.lostTo(2))
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 1, SubjectKey: "custodian-1",
		LostAt: held, Ground: GroundWithdrawn, Removal: named(listed(2)), EndedAt: ended,
	}, s.machines[2].log.ended(t, 1))
	_, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.ErrorIs(t, err, ErrNotLost)

	s.reads(listed(3, s.removal(1)))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, lostAgain, s.machines[2].log.kinds())
	require.Equal(t, named(listed(3, s.removal(1))), s.machines[2].log.lost(t, 2).Removal)
}

// A list older than the one a custodian went by is not taken, nor another
// list of that serial, nor a list it cannot read: what it holds on a
// removal stays as it is, and it says why, once each. A newer list is
// taken.
func TestRemoval_AnOlderListAnotherOfItsSerialOrNoneChangesNothing(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(5, s.removal(1)))
	s.start(1)
	s.start(3)
	two := s.startCounted(2)
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	for name, put := range map[string]func(){
		"an older list":                   func() { s.reads(listed(4), 2) },
		"another list of the same serial": func() { s.reads(Removals{Serial: 5, SHA256: listed(6).SHA256}, 2) },
		"a list that cannot be read":      func() { s.cannotRead(errors.New("the list does not verify under the operator key"), 2) },
	} {
		put()
		s.rounds(3, 2)
		require.Equal(t, []uint32{1}, s.lostTo(2), name)
		require.Len(t, s.machines[2].log.kinds(), 1, name)
	}
	require.Equal(t, 1, two.times("the operator's stop list is older than the one this custodian went by, and is not taken"))
	require.Equal(t, 1, two.times("the operator's stop list is another than the one this custodian went by under the same serial, and is not taken"))
	require.Equal(t, 1, two.times("the operator's stop list could not be read; what this custodian holds on its removals stays as it is"))

	s.reads(listed(6), 2)
	s.rounds(1, 2)
	require.Empty(t, s.lostTo(2))
	require.Equal(t, lostEnded, s.machines[2].log.kinds())
	require.Equal(t, GroundWithdrawn, s.machines[2].log.ended(t, 1).Ground)
}

// A holding on a removal outlives a restart: it is there at once, from the
// log, and goes on with the list read at the first round, while a holding
// on silence ends, as restarted. Started again, the custodian does not take
// a list older than the one on its log; a newer one that no longer removes
// the machine ends the holding.
func TestRemoval_AHoldingOnARemovalOutlivesARestart(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(2, s.removal(1)))
	s.startAll()
	s.goes(3)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1, 3}, s.lostTo(2))
	log := s.machines[2].log
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost}, log.kinds())
	removed := log.lost(t, 0)
	require.Equal(t, GroundOperator, removed.Ground)

	s.clock.Step(100 * lostAfter)
	s.start(2)
	require.Equal(t, []Holding{{Place: 1, ID: "custodian-1", Held: removed.HeldAt}}, s.machines[2].h.Lost())
	statedAt := s.clock.Now()
	answer, err := s.machines[2].h.Answer(s.asks(3, 2, statement.AboutLost, 1, nil))
	require.NoError(t, err, "it says that it holds custodian 1 lost before its first round")
	require.NotEmpty(t, answer)
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost, audit_event.KindCustodianLost, audit_event.KindCustodianHeard}, log.kinds())
	restarted := log.ended(t, 2)
	require.EqualValues(t, 3, restarted.Subject)
	require.Equal(t, GroundRestarted, restarted.Ground)
	require.True(t, restarted.EndedAt.After(statedAt))

	s.start(2)
	s.reads(listed(1), 2)
	s.rounds(2, 2)
	require.Contains(t, s.lostTo(2), uint32(1), "a list older than the one on the log is not taken after a restart")
	require.Len(t, log.kinds(), 3)

	s.reads(listed(3), 2)
	s.rounds(1, 2)
	require.NotContains(t, s.lostTo(2), uint32(1))
	kinds := log.kinds()
	require.Equal(t, audit_event.KindCustodianHeard, kinds[len(kinds)-1])
	withdrawn := log.ended(t, len(kinds)-1)
	require.EqualValues(t, 1, withdrawn.Subject)
	require.Equal(t, GroundWithdrawn, withdrawn.Ground)
	require.Equal(t, removed.HeldAt, withdrawn.LostAt)

	// Started again once more: the list on its log is the one that withdrew
	// the removal, and the list before it, which removes custodian 1, is not
	// taken.
	s.start(2)
	s.reads(listed(2, s.removal(1)), 2)
	s.rounds(2, 2)
	require.NotContains(t, s.lostTo(2), uint32(1))
	require.Len(t, log.kinds(), len(kinds))
}

// A removal read at the round at which the machine's silence would have
// it held lost makes one holding, on the removal.
func TestRemoval_ARemovalAndASilenceAtOneRoundAreOneHolding(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1))
	s.startAll()
	s.goes(1)
	s.rounds(7, 2)
	require.Empty(t, s.lostTo(2), "custodian 1 has not been silent for longer than the policy says yet")
	s.reads(listed(2, s.removal(1)))
	s.rounds(1, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost}, s.machines[2].log.kinds())
	require.Equal(t, GroundOperator, s.machines[2].log.lost(t, 0).Ground)
}

// A holding on a removal of a machine that is no member of the set a
// custodian hears when it is started again ends, as replaced: a re-dealing
// has put another machine in that place.
func TestRemoval_AHoldingOnARemovalOfAMachineNoMemberAnyMoreEndsAsReplaced(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(2, s.removal(1)))
	s.startAll()
	s.rounds(1, 2)
	held := s.clock.Now()
	require.Equal(t, []uint32{1}, s.lostTo(2))
	// A re-dealing put a machine of the reserve in place 1, and custodian 2
	// is started again under the set it left.
	s.machines[1].id = "reserve-1"
	s.start(2)
	require.Empty(t, s.lostTo(2))
	s.rounds(1, 2)
	ended := s.clock.Now()
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 1, SubjectKey: "custodian-1",
		LostAt: held, Ground: GroundReplaced, EndedAt: ended,
	}, s.machines[2].log.ended(t, 1))
	require.Empty(t, s.lostTo(2), "the removal names custodian-1, and reserve-1 is in place 1")
}

// A removal is of its policy: under the operator's next policy, a custodian
// started again ends what it held on a removal under the policy before, as
// restarted, and the list, which removes nothing under the next policy,
// holds nobody lost.
func TestRemoval_AHoldingOnARemovalIsOfItsPolicy(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(2, s.removal(1)))
	s.startAll()
	s.rounds(1, 2)
	held := s.clock.Now()
	cfg := s.config(2)
	cfg.PolicySerial, cfg.PolicySHA256 = serial+1, strings.Repeat("ef", 32)
	h := s.use(2, cfg)
	require.Empty(t, h.Lost())
	s.rounds(1, 2)
	ended := s.clock.Now()
	require.Equal(t, heardPayload{
		PolicySerial: serial, PolicySHA256: policy, Index: 2, Subject: 1, SubjectKey: "custodian-1",
		LostAt: held, Ground: GroundRestarted, EndedAt: ended,
	}, s.machines[2].log.ended(t, 1))
	require.Empty(t, s.lostTo(2))
	require.Len(t, s.machines[2].log.kinds(), 2)
}

// What a custodian the operator removed says counts in no decision about
// another. Custodians 1 and 2 hold custodian 3 lost on its silence, and
// with custodian 1's statement custodian 2 decides that it is lost. Once
// the operator removes custodian 1, custodian 2 does not ask it, and is one
// holding short of the threshold.
func TestRemoval_ARemovedCustodianSaysNothingThatCounts(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1))
	s.startAll()
	s.goes(3)
	s.rounds(8, 1, 2)
	require.Equal(t, []uint32{3}, s.lostTo(1))
	require.Equal(t, []uint32{3}, s.lostTo(2))
	_, err := s.machines[2].h.Decide(context.Background(), 3)
	require.NoError(t, err, "before the removal, custodian 1's statement counts")

	s.reads(listed(2, s.removal(1)))
	s.rounds(1, 1, 2)
	require.Equal(t, []uint32{1, 3}, s.lostTo(2))
	s.questions()
	_, err = s.machines[2].h.Decide(context.Background(), 3)
	require.ErrorIs(t, err, ErrUndecided)
	require.ErrorContains(t, err, "custodian 1: the operator removed it, and it is not asked")
	for _, q := range s.questions() {
		require.False(t, q.about == statement.AboutLost, "custodian %d asked custodian %d whether it holds custodian %d lost", q.from, q.to, q.subject)
	}
}

// A custodian held lost on its silence when the operator removes it is
// held so until it answers; at that round the holding on silence ends, as
// answered, and one on the removal is recorded in its place.
func TestRemoval_ASilentCustodianRemovedIsHeldOnTheRemovalOnceItAnswers(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(1))
	s.startAll()
	s.goes(1)
	s.rounds(8, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	s.reads(listed(2, s.removal(1)))
	s.rounds(2, 2)
	log := s.machines[2].log
	require.Equal(t, []audit_event.Kind{audit_event.KindCustodianLost}, log.kinds())
	require.Equal(t, GroundSilence, log.lost(t, 0).Ground)

	s.comes(1)
	s.rounds(1, 2)
	at := s.clock.Now()
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Equal(t, lostAgain, log.kinds())
	require.Equal(t, GroundAnswered, log.ended(t, 1).Ground)
	again := log.lost(t, 2)
	require.Equal(t, GroundOperator, again.Ground)
	require.Equal(t, at, again.HeldAt)
	s.rounds(3, 2)
	require.Len(t, log.kinds(), 3)
}

// A hearing of a new set goes on from the hearing before with what that one
// held on a removal, and with the list it went by: a list older than that
// one is not taken by the new hearing either.
func TestRemoval_ANewSetGoesOnWithTheHoldingOnARemoval(t *testing.T) {
	s := newSet(t, 3, 2)
	s.reads(listed(3, s.removal(1)))
	s.startAll()
	s.rounds(1, 2)
	held := s.machines[2].log.lost(t, 0).HeldAt

	// A re-dealing replaced custodian 3 by a machine of the reserve, in
	// place 3.
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	cfg := s.config(2)
	cfg.Members[2] = Member{Place: 3, ID: "reserve-1", Key: key.Public(), Endpoint: "https://reserve-1.test",
		Verifier: &chipCheck{Verifier: tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())}, Measurements: []string{hex.EncodeToString(chip.Measurement())}}
	cfg.Before = s.machines[2].h
	next := s.use(2, cfg)
	require.Equal(t, []Holding{{Place: 1, ID: "custodian-1", Held: held}}, next.Lost())

	s.reads(listed(2), 2)
	s.rounds(2, 2)
	require.Equal(t, []uint32{1}, s.lostTo(2))
	require.Len(t, s.machines[2].log.kinds(), 1)
}
