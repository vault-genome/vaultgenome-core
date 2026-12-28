// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// signsWith is machine c of the custody signing under its signing key.
func signsWith(c *custodian) func(msg []byte) ([]byte, error) {
	return func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) }
}

// personAsks is a person's question, as a machine of the custody has it:
// the person's key and a number, each made of n.
func personAsks(n byte) ConsoleAsk {
	return ConsoleAsk{Asker: hex.EncodeToString(bytes.Repeat([]byte{n}, crypto.Ed25519PublicKeySize)), Nonce: bytes.Repeat([]byte{n}, tee.NonceMinBytes)}
}

// ringTold is a ring as a custodian tells of it: a turn some moves have
// led to, and one that is under way.
func ringTold() *RingSeen {
	return &RingSeen{CountedAt: t0.Add(time.Minute), Turn: 4, Primary: 1,
		Servers: []ServerSeen{{Server: 1, Failed: FilterPrimary}, {Server: 2, Score: 93, Parts: &PartsSeen{Copy: 33333, Answer: 20000, Headroom: 20000, Processor: 20000}, TookMillis: 12}, {Server: 3, Failed: FilterCopy}},
		Moves: []MoveSeen{{Turn: 0, From: 1, To: 2, Trigger: TriggerHeartbeatTimeout, ContinuedAt: t0.Add(-3 * time.Hour)}, {Turn: 1, From: 2, To: 3, Trigger: TriggerHeartbeatTimeout, ContinuedAt: t0.Add(-2 * time.Hour)},
			{Turn: 2, From: 3, To: 2, Trigger: TriggerHeartbeatTimeout, ContinuedAt: t0.Add(-time.Hour)}, {Turn: 3, From: 2, To: 1, Trigger: TriggerCompromise, ContinuedAt: t0}},
		Moving: &MoveSeen{Turn: 4, From: 1, To: 2, Trigger: TriggerHeartbeatTimeout, SaidAt: t0, DecidedAt: t0.Add(30 * time.Second)}}
}

// viewBy is a view machine c of the custody gives, as m, to one question,
// whatever it says: signed under c's key with no look at its form.
func (r *ring) viewBy(c *custodian, m Custodian, ask ConsoleAsk, edit ...func(*FleetView)) []byte {
	r.t.Helper()
	v := FleetView{Schema: FleetViewSchema, PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Custodian: m.SigningKeyID, Index: m.Index,
		Asker: ask.Asker, Nonce: ask.Nonce, At: t0.Add(time.Minute), Stop: StopSeen{Error: "the list cannot be read"}, Alg: crypto.RecordAlg(m.SigningKey().Suite)}
	if m.Index != 0 {
		v.Ring = ringTold()
	}
	for _, e := range edit {
		e(&v)
	}
	var err error
	v.Signature, err = signUnder(v.unsigned(), signsWith(c))
	must(r.t, err)
	raw, err := json.Marshal(v)
	must(r.t, err)
	return raw
}

// A custodian answers one person's one question with what it knows of the
// fleet, under its own key: the ring as it has it, the primary's heartbeat
// under the sentinel's key and the stop list under the operator's, both of
// which the reader holds to those keys. The answer is no answer to anybody
// else, nor to the person's next question.
func TestFleetView_AMachineOfTheCustodyAnswersAPerson(t *testing.T) {
	r := newRing(t)
	r.atWork()
	r.machinesSaid()
	r.receives(2, 0, 1)
	c, two := r.custodians[1], r.pol.Custody.Custodians[1]
	b := r.board(2, nil)
	b.Tend(t.Context())
	b.Wait()
	events, err := logOf(c)()
	must(t, err)
	ring, err := b.Seen(events, r.watches(2, 0, 1).Heard())
	must(t, err)
	list, err := revocation.Sign(revocation.List{Serial: 3, IssuedAt: t0, StopAll: true, Reason: "drill", SigningKeyID: "operator"}, r.operator)
	must(t, err)
	rawList, err := json.Marshal(list)
	must(t, err)

	ask, at := personAsks(1), r.clock.Now()
	v, err := SignFleetView(r.pol, &ring, StopSeen{List: rawList, NotRecorded: "the log is another act's"}, ask, at, two, signsWith(c))
	must(t, err)
	given, err := EncodeFleetView(v)
	must(t, err)
	taken, err := ParseFleetView(given, r.pol, two.SigningKeyID, ask)
	must(t, err)
	if !reflect.DeepEqual(taken, v) || taken.Schema != FleetViewSchema || taken.Index != 2 || taken.Asker != ask.Asker || !taken.At.Equal(at) || len(taken.Signature) == 0 {
		t.Fatalf("the view as the person took it: %+v; as it was signed: %+v", taken, v)
	}
	if h, ok, err := taken.Ring.Heard(r.pol); err != nil || !ok || h.Sentinel != r.servers[0].id() || h.Status != sentinel.StatusWatching {
		t.Fatalf("the heartbeat in the view: %+v, %v, %v", h, ok, err)
	}
	if l, ok, err := taken.Stop.InForce(r.operator.Public(), "operator"); err != nil || !ok || !l.StopAll || l.Serial != 3 {
		t.Fatalf("the stop list in the view: %+v, %v, %v", l, ok, err)
	}
	// What it carries of others is held to their keys, and not to the
	// custodian's word for it.
	other, _ := operatorKey(t)
	if _, ok, err := taken.Stop.InForce(other, "operator"); err == nil || ok {
		t.Errorf("a stop list under another operator's key: %v, %v", ok, err)
	}
	if _, ok, err := (StopSeen{Error: "the list cannot be read"}).InForce(r.operator.Public(), "operator"); ok || err != nil {
		t.Errorf("a machine that can read no stop list: %v, %v", ok, err)
	}

	for name, next := range map[string]ConsoleAsk{
		"another person":             {Asker: personAsks(2).Asker, Nonce: ask.Nonce},
		"the same person, once more": {Asker: ask.Asker, Nonce: personAsks(2).Nonce},
	} {
		if _, err := ParseFleetView(given, r.pol, two.SigningKeyID, next); err == nil || !strings.Contains(err.Error(), "answers another question") {
			t.Errorf("a view taken as the answer to %s: %v", name, err)
		}
	}

}

// A machine of the reserve holds the stop list, and knows of no ring until
// a re-dealing gives it a place; from then on it tells of the ring as the
// custodian of that place.
func TestFleetView_AMachineOfTheReserve(t *testing.T) {
	r := newRing(t)
	r.provideReserve(1)
	ask, stop, spare := personAsks(1), StopSeen{List: []byte("{}")}, r.pol.Custody.Reserve[0]
	for place, ring := range map[uint32]*RingSeen{0: nil, 3: ringTold()} {
		me := spare
		me.Index = place
		v, err := SignFleetView(r.pol, ring, stop, ask, t0, me, signsWith(r.reserve[0]))
		must(t, err)
		given, err := EncodeFleetView(v)
		must(t, err)
		if taken, err := ParseFleetView(given, r.pol, spare.SigningKeyID, ask); err != nil || taken.Index != place || !reflect.DeepEqual(taken, v) {
			t.Fatalf("a machine of the reserve in place %d: %+v, %v", place, taken, err)
		}
	}
}

// A view is taken from the machine asked, under its key and the reader's
// policy, of that policy's fleet, in answer to the question, and as it was
// signed.
func TestParseFleetView_Refusals(t *testing.T) {
	r := newRing(t)
	r.provideReserve(1)
	ask := personAsks(1)
	two, three := r.pol.Custody.Custodians[1], r.pol.Custody.Custodians[2]
	from := func(edit ...func(*FleetView)) []byte { return r.viewBy(r.custodians[1], two, ask, edit...) }
	ring := func(edit func(*RingSeen)) []byte { return from(func(v *FleetView) { edit(v.Ring) }) }
	if _, err := ParseFleetView(from(), r.pol, two.SigningKeyID, ask); err != nil {
		t.Fatalf("a view as it is given: %v", err)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"of another schema":                    {from(func(v *FleetView) { v.Schema = BoardSchema }), "schema"},
		"under the serial after":               {from(func(v *FleetView) { v.PolicySerial++ }), "stands under policy serial"},
		"under another policy":                 {from(func(v *FleetView) { v.PolicySHA256 = strings.Repeat("0", 64) }), "stands under policy serial"},
		"under no policy":                      {from(func(v *FleetView) { v.PolicySerial = 0 }), "names the policy it is under"},
		"under a digest too short":             {from(func(v *FleetView) { v.PolicySHA256 = "abc123" }), "names the policy it is under"},
		"another custodian's":                  {r.viewBy(r.custodians[2], three, ask), "the view is of"},
		"signed under another custodian's key": {r.viewBy(r.custodians[2], two, ask), "the view's signature does not verify under the key of"},
		"at another custodian's place":         {from(func(v *FleetView) { v.Index = 3 }), "and says it is custodian 3"},
		"at no place":                          {from(func(v *FleetView) { v.Index, v.Ring = 0, nil }), "and says it is custodian 0"},
		"to another person":                    {from(func(v *FleetView) { v.Asker = personAsks(2).Asker }), "answers another question"},
		"to another number":                    {from(func(v *FleetView) { v.Nonce = personAsks(2).Nonce }), "answers another question"},
		"with no time":                         {from(func(v *FleetView) { v.At = time.Time{} }), "says when it was given"},
		"with no ring":                         {from(func(v *FleetView) { v.Ring = nil }), "tells of its ring"},
		"with no stop list and no reason":      {from(func(v *FleetView) { v.Stop = StopSeen{} }), "tells of the stop list it holds"},
		"with a stop list and a reason":        {from(func(v *FleetView) { v.Stop.List = []byte("{}") }), "tells of the stop list it holds"},
		"with no stop list that is unrecorded": {from(func(v *FleetView) { v.Stop.NotRecorded = "the disk is full" }), "tells of the stop list it holds"},
		"of a primary the fleet has not":       {ring(func(s *RingSeen) { s.Primary = 9 }), "names no such server"},
		"counted at no time":                   {ring(func(s *RingSeen) { s.CountedAt = time.Time{} }), "says when it counted"},
		"with a heartbeat heard at no time":    {ring(func(s *RingSeen) { s.Heartbeat = []byte("{}") }), "are told together"},
		"heard with no heartbeat":              {ring(func(s *RingSeen) { s.HeardAt = t0 }), "are told together"},
		"with a server missing":                {ring(func(s *RingSeen) { s.Servers = s.Servers[:2] }), "a board of 2 lines under a policy whose fleet is 3 servers"},
		"with its servers out of order":        {ring(func(s *RingSeen) { s.Servers[1], s.Servers[2] = s.Servers[2], s.Servers[1] }), "line 2 of the board is of fleet server 3"},
		"with a score of nothing":              {ring(func(s *RingSeen) { s.Servers[1].Parts = nil }), "a score comes with what it is made of"},
		"with the parts of no score":           {ring(func(s *RingSeen) { s.Servers[2].Parts = &PartsSeen{} }), "a score comes with what it is made of"},
		"with an answer sooner than asked":     {ring(func(s *RingSeen) { s.Servers[1].TookMillis = -1 }), "a score comes with what it is made of"},
		"with a copy newer than the newest":    {ring(func(s *RingSeen) { s.Servers[1].LagMillis = -1 }), "a score comes with what it is made of"},
		"with a score over 100":                {ring(func(s *RingSeen) { s.Servers[1].Score = 101 }), "a score is 0 to 100"},
		"with a filter that is none":           {ring(func(s *RingSeen) { s.Servers[2].Failed = "luck" }), "which is no filter of a board"},
		"with a primary that has a score":      {ring(func(s *RingSeen) { s.Servers[0] = ServerSeen{Server: 1, Score: 5, Parts: &PartsSeen{Copy: 5000}} }), "its line of fleet server 1 does not agree"},
		"with more moves than are told":        {ring(func(s *RingSeen) { s.Moves = make([]MoveSeen, MaxMovesSeen+1) }), "9 moves told in turn 4; a custodian tells of the latest 4"},
		"with a move left out":                 {ring(func(s *RingSeen) { s.Moves = s.Moves[1:] }), "3 moves told in turn 4; a custodian tells of the latest 4"},
		"with a move told twice":               {ring(func(s *RingSeen) { s.Moves[1] = s.Moves[0] }), "told in turn 4 where one of turn 1 from fleet server 2 is"},
		"with a move from another server":      {ring(func(s *RingSeen) { s.Moves[2].From = 1 }), "a move of turn 2 from fleet server 1 to 2, told in turn 4 where one of turn 2 from fleet server 3 is"},
		"with a move to nowhere":               {ring(func(s *RingSeen) { s.Moves[3].To = 9 }), "a move of turn 3 from fleet server 2 to 9"},
		"with a move to another primary":       {ring(func(s *RingSeen) { s.Moves[3].To = 3 }), "the last move went to fleet server 3, and fleet server 1 is the primary of turn 4"},
		"with a move from nowhere":             {ring(func(s *RingSeen) { s.Moving.From = 0 }), "a move of turn 4 from fleet server 0 to 2"},
		"with a move to where it was":          {ring(func(s *RingSeen) { s.Moves[3].To = 2 }), "a move of turn 3 from fleet server 2 to 2"},
		"with a move of a turn to come":        {ring(func(s *RingSeen) { s.Moving.Turn = 5 }), "told in turn 4"},
		"bound with a move under way":          {ring(func(s *RingSeen) { s.BoundUntil = t0.Add(time.Hour) }), "is bound by no decision before it"},
		"with another score than was signed": {changed(t, from(), func(d map[string]any) {
			d["ring"].(map[string]any)["servers"].([]any)[1].(map[string]any)["score"] = 94
		}), "the view's signature does not verify"},
		"with another time than was signed": {changed(t, from(), func(d map[string]any) { d["at"] = "2026-09-15T01:00:01Z" }), "the view's signature does not verify"},
		"with a field a view has not":       {changed(t, from(), func(d map[string]any) { d["note"] = "trust me" }), "decode"},
		"with more after it":                {append(from(), []byte("{}")...), "trailing data"},
		"too long":                          {append(from(), bytes.Repeat([]byte(" "), MaxFleetViewBytes)...), "is at most"},
		"that is no document":               {[]byte("the fleet, please"), "decode"},
	} {
		if v, err := ParseFleetView(tc.raw, r.pol, two.SigningKeyID, ask); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(v, FleetView{}) {
			t.Errorf("%s: %+v, %v; want %q", name, v, err, tc.want)
		}
	}
	// A machine of the reserve is asked, and no other machine.
	spare := r.pol.Custody.Reserve[0]
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"with a ring and no place":           {r.viewBy(r.reserve[0], spare, ask, func(v *FleetView) { v.Ring = ringTold() }), "one that has none tells of none"},
		"in a place the custodians have not": {r.viewBy(r.reserve[0], spare, ask, func(v *FleetView) { v.Index, v.Ring = 4, ringTold() }), "says it is custodian 4 of 3"},
	} {
		if _, err := ParseFleetView(tc.raw, r.pol, spare.SigningKeyID, ask); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a machine of the reserve %s: %v; want %q", name, err, tc.want)
		}
	}
	// A custodian under another policy says so under its key, with the stop
	// list it holds. Nobody else says it for it.
	later := func(v *FleetView) { v.PolicySerial++ }
	var other *OtherPolicyError
	if _, err := ParseFleetView(from(later), r.pol, two.SigningKeyID, ask); !errors.As(err, &other) || other.Custodian != two.SigningKeyID ||
		other.PolicySerial != r.pol.Serial+1 || !reflect.DeepEqual(other.Stop, StopSeen{Error: "the list cannot be read"}) {
		t.Errorf("a custodian under another policy: %+v, %v", other, err)
	}
	if _, err := ParseFleetView(r.viewBy(r.custodians[2], two, ask, later), r.pol, two.SigningKeyID, ask); err == nil || errors.As(err, &other) {
		t.Errorf("another custodian says of this one that it is under another policy: %v", err)
	}
	if _, err := ParseFleetView(from(), r.pol, "someone-else", ask); err == nil || !strings.Contains(err.Error(), `names no machine that signs under "someone-else"`) {
		t.Errorf("a machine the policy has not: %v", err)
	}
	if _, err := ParseFleetView(from(), newQuorum(t).pol, two.SigningKeyID, ask); err == nil || !strings.Contains(err.Error(), "names no fleet") {
		t.Errorf("under a policy with no fleet: %v", err)
	}
}

// What is not signed as a view: to a question of no form, by a machine the
// policy has not, and with nothing to sign it. And a view no reader would
// take whole is not given.
func TestSignFleetView_Refusals(t *testing.T) {
	r := newRing(t)
	two, stop := r.pol.Custody.Custodians[1], StopSeen{Error: "the list cannot be read"}
	stranger := two
	stranger.SigningKeyID = "someone-else"
	for name, tc := range map[string]struct {
		pol  Policy
		ring *RingSeen
		ask  ConsoleAsk
		me   Custodian
		sign func([]byte) ([]byte, error)
		want string
	}{
		"under a policy with no fleet":         {newQuorum(t).pol, ringTold(), personAsks(1), two, r.signsAs(2), "names no fleet"},
		"by a machine the policy has not":      {r.pol, ringTold(), personAsks(1), stranger, r.signsAs(2), "names no machine that signs under"},
		"with no ring":                         {r.pol, nil, personAsks(1), two, r.signsAs(2), "tells of its ring"},
		"to a person with no key":              {r.pol, ringTold(), ConsoleAsk{Nonce: personAsks(1).Nonce}, two, r.signsAs(2), "under an Ed25519 key"},
		"to a person whose key is in capitals": {r.pol, ringTold(), ConsoleAsk{Asker: strings.Repeat("AB", 32), Nonce: personAsks(1).Nonce}, two, r.signsAs(2), "under an Ed25519 key"},
		"to a short number":                    {r.pol, ringTold(), ConsoleAsk{Asker: personAsks(1).Asker, Nonce: []byte{1}}, two, r.signsAs(2), "a console asks with a number of"},
		"to a long number":                     {r.pol, ringTold(), ConsoleAsk{Asker: personAsks(1).Asker, Nonce: bytes.Repeat([]byte{1}, MaxConsoleNonce+1)}, two, r.signsAs(2), "a console asks with a number of"},
		"with nothing to sign it":              {r.pol, ringTold(), personAsks(1), two, nil, "sign the view of the fleet: no key to sign it under"},
		"under a key that is gone":             {r.pol, ringTold(), personAsks(1), two, func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }, "sign the view of the fleet: the key is gone"},
	} {
		if v, err := SignFleetView(tc.pol, tc.ring, stop, tc.ask, t0, tc.me, tc.sign); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(v, FleetView{}) {
			t.Errorf("%s: %+v, %v; want %q", name, v, err, tc.want)
		}
	}
	v, err := SignFleetView(r.pol, ringTold(), StopSeen{List: bytes.Repeat([]byte("x"), MaxFleetViewBytes)}, personAsks(1), t0, two, r.signsAs(2))
	must(t, err)
	if raw, err := EncodeFleetView(v); err == nil || raw != nil || !strings.Contains(err.Error(), "a reader takes at most") {
		t.Errorf("a view larger than a reader takes: %d bytes, %v", len(raw), err)
	}
}
