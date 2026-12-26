// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A heartbeat in a turn of a fleet's ring carries a number of its own,
// and may say the serial of the operator's stop list its sentinel holds
// and why it halted (ADR 0045, decisions 3, 5 and 6): under the signature,
// and in no heartbeat of another schema.
func TestHeartbeatOfARing_SaysItsNumberItsStopAndWhyItHalted(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	pub, id := key.Public(), KeyID(key.Public())
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	digest, arming := strings.Repeat("ab", 32), strings.Repeat("c1", 32)
	nonce := bytes.Repeat([]byte{0x5e}, HeartbeatNonceBytes)
	other := bytes.Clone(nonce)
	other[0] ^= 1
	beat := func(turn *uint64, edit func(*Heartbeat)) Heartbeat {
		h := Heartbeat{Sentinel: id, Seq: 1, At: now, StartedAt: now, Status: StatusWatching, Arming: arming, Custody: &HeartbeatCustody{
			PolicySerial: 7, PolicySHA256: digest, Turn: turn, Holders: []Holder{
				{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "custodian-3"},
			}}}
		if turn != nil {
			h.Nonce = nonce
		}
		if edit != nil {
			edit(&h)
		}
		return h
	}
	said := 0
	stopped := func(reason string, turn *uint64) func(*Heartbeat) {
		return func(h *Heartbeat) { h.Status, h.Halt = StatusStopped, &Halt{Reason: reason, Turn: turn} }
	}
	movedTo := func(turn *uint64, server uint32) func(*Heartbeat) {
		return func(h *Heartbeat) {
			h.Status, h.Halt = StatusStopped, &Halt{Reason: HaltTurnMoved, Turn: turn, Server: server}
		}
	}
	both := func(a, b func(*Heartbeat)) func(*Heartbeat) { return func(h *Heartbeat) { a(h); b(h) } }
	serial := func(n uint64) func(*Heartbeat) { return func(h *Heartbeat) { h.StopSerial = n } }

	for name, h := range map[string]Heartbeat{
		"watching, under no stop list":          beat(inTurn(2), nil),
		"watching, under a list of serial 3":    beat(inTurn(2), serial(3)),
		"stopped when its run was ended":        beat(inTurn(2), func(h *Heartbeat) { h.Status = StatusStopped }),
		"stopped by the operator's list":        beat(inTurn(2), both(serial(3), stopped(HaltOperator, nil))),
		"stopped: the custodians are not heard": beat(inTurn(2), stopped(HaltNotHeard, nil)),
		"stopped: the ring moved to turn 3":     beat(inTurn(2), movedTo(inTurn(3), 1)),
		"stopped: its turn went on on server 1": beat(inTurn(2), movedTo(inTurn(2), 1)),
	} {
		signed, err := SignHeartbeat(h, key)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := encode(signed)
		must(t, err)
		back, err := ParseHeartbeat(raw, pub)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if back.Schema != HeartbeatSchemaV4 || !bytes.Equal(back.Nonce, nonce) || back.StopSerial != h.StopSerial || (back.Halt == nil) != (h.Halt == nil) {
			t.Fatalf("%s: read back as %+v", name, back)
		}
		// Each is under the signature: its number always, its serial and its
		// halt where it says them.
		changes := []string{strings.Replace(string(raw), `"nonce": "`+base64.StdEncoding.EncodeToString(nonce)+`"`, `"nonce": "`+base64.StdEncoding.EncodeToString(other)+`"`, 1)}
		if changes[0] == string(raw) {
			t.Fatalf("%s: the number was not changed in %s", name, raw)
		}
		for _, c := range []string{
			strings.Replace(string(raw), `"stop_serial": 3`, `"stop_serial": 2`, 1),
			strings.Replace(string(raw), `"reason": "not_heard"`, `"reason": "turn_moved"`, 1),
			strings.Replace(string(raw), `"turn": 3`, `"turn": 4`, 1),
			strings.Replace(string(raw), `"server": 1`, `"server": 2`, 1),
		} {
			if c != string(raw) {
				changes = append(changes, c)
			}
		}
		for _, changed := range changes {
			if _, err := ParseHeartbeat([]byte(changed), pub); err == nil {
				t.Fatalf("%s: a heartbeat changed after it was signed is read", name)
			}
		}
		said += len(changes)
	}

	// Seven numbers, two serials, one reason, one turn and two servers were
	// changed.
	if said != 13 {
		t.Fatalf("%d changes after the signature were tried, want 13", said)
	}

	for name, tc := range map[string]struct {
		h    Heartbeat
		want string
	}{
		"of a ring, with no number":       {beat(inTurn(0), func(h *Heartbeat) { h.Nonce = nil }), "carries a number of its own of 16 bytes, not 0"},
		"of a ring, with a short number":  {beat(inTurn(0), func(h *Heartbeat) { h.Nonce = nonce[:8] }), "carries a number of its own of 16 bytes, not 8"},
		"of no ring, with a number":       {beat(nil, func(h *Heartbeat) { h.Nonce = nonce }), "in a turn of a fleet's ring (v4), and in no other"},
		"of no ring, under a stop list":   {beat(nil, serial(3)), "in a turn of a fleet's ring (v4), and in no other"},
		"of no ring, halted":              {beat(nil, stopped(HaltNotHeard, nil)), "in a turn of a fleet's ring (v4), and in no other"},
		"watching, and halted":            {beat(inTurn(2), func(h *Heartbeat) { h.Halt = &Halt{Reason: HaltNotHeard} }), `that says "watching" says why it halted`},
		"stopped by a list it names not":  {beat(inTurn(2), stopped(HaltOperator, nil)), "names the list's serial"},
		"not heard, in a turn":            {beat(inTurn(2), stopped(HaltNotHeard, inTurn(3))), `stopped for "not_heard" names a turn`},
		"stopped by the operator, a turn": {beat(inTurn(2), both(serial(3), stopped(HaltOperator, inTurn(3)))), `stopped for "operator" names a turn`},
		"moved on, to no turn":            {beat(inTurn(2), movedTo(nil, 1)), "names where it is"},
		"moved on, to no server":          {beat(inTurn(2), movedTo(inTurn(3), 0)), "names where it is"},
		"moved on, to an earlier turn":    {beat(inTurn(2), movedTo(inTurn(1), 1)), "names where it is"},
		"not heard, on a server": {beat(inTurn(2), func(h *Heartbeat) {
			h.Status, h.Halt = StatusStopped, &Halt{Reason: HaltNotHeard, Server: 1}
		}), `stopped for "not_heard" names a turn or a server`},
		"stopped for a reason of no kind": {beat(inTurn(2), stopped("tired", nil)), `stopped for "tired"`},
	} {
		h := tc.h
		h.Schema = h.schema()
		if err := h.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// A word given in a turn of a fleet's ring carries the operator's stop
// list whole, names the turn's primary, and answers a heartbeat by its
// number (ADR 0045, decision 2): under the custodian's signature, and in
// no word of another schema.
func TestWordOfARing_CarriesTheStopThePrimaryAndTheHeartbeatItAnswers(t *testing.T) {
	r := newWordRig(t)
	operator, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	list, err := revocation.Sign(revocation.List{Serial: 4, IssuedAt: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), StopAll: true, Reason: "an intrusion is being looked into", SigningKeyID: "operator-1"}, operator)
	must(t, err)
	nonce := bytes.Repeat([]byte{0x7a}, HeartbeatNonceBytes)
	other := bytes.Clone(nonce)
	other[0] ^= 1
	ring := func(edit func(*Word)) Word {
		w := r.word()
		w.Turn, w.Primary, w.Answers, w.Stop = inTurn(1), 2, nonce, &list
		if edit != nil {
			edit(&w)
		}
		return w
	}
	c := r.check
	c.Turn = inTurn(1)
	raw := r.said(ring(nil))
	got, _, err := ParseWord(raw, c)
	must(t, err)
	if got.Schema != WordSchemaV2 || got.Primary != 2 || !bytes.Equal(got.Answers, nonce) || got.Stop == nil {
		t.Fatalf("a word of turn 1: %+v", got)
	}
	// The list is the operator's, whole: it verifies under the operator's
	// key as the word carries it.
	carried, err := encode(*got.Stop)
	must(t, err)
	if _, err := revocation.Parse(carried, operator.Public(), "operator-1"); err != nil {
		t.Fatalf("the list a word carries: %v", err)
	}
	// What the word carries is under the custodian's signature.
	for _, changed := range []string{
		strings.Replace(string(raw), `"primary": 2`, `"primary": 3`, 1),
		strings.Replace(string(raw), `"stop_all": true`, `"stop_all": false`, 1),
		strings.Replace(string(raw), `"answers": "`+base64.StdEncoding.EncodeToString(nonce)+`"`, `"answers": "`+base64.StdEncoding.EncodeToString(other)+`"`, 1),
	} {
		if changed == string(raw) {
			t.Fatal("the change was not made")
		}
		if _, _, err := ParseWord([]byte(changed), c); err == nil {
			t.Fatal("a word changed after it was signed is taken")
		}
	}
	// A word that answers no heartbeat yet, under no list, is a word.
	bare := ring(func(w *Word) { w.Answers, w.Stop = nil, nil })
	if _, _, err := ParseWord(r.said(bare), c); err != nil {
		t.Fatalf("a word of turn 1 that answers no heartbeat, under no list: %v", err)
	}

	for name, tc := range map[string]struct {
		w    Word
		want string
	}{
		"of no turn, with a list":      {ring(func(w *Word) { w.Turn, w.Primary, w.Answers = nil, 0, nil }), "in a turn of a fleet's ring (v2), and in no other"},
		"of no turn, naming a primary": {ring(func(w *Word) { w.Turn, w.Answers, w.Stop = nil, nil, nil }), "in a turn of a fleet's ring (v2), and in no other"},
		"of no turn, answering":        {ring(func(w *Word) { w.Turn, w.Primary, w.Stop = nil, 0, nil }), "in a turn of a fleet's ring (v2), and in no other"},
		"of a turn, naming no primary": {ring(func(w *Word) { w.Primary = 0 }), "names that turn's primary, by its index from 1"},
		"answering by a short number":  {ring(func(w *Word) { w.Answers = nonce[:8] }), "by its number of 16 bytes, not 8"},
		"carrying a list of no schema": {ring(func(w *Word) { l := list; l.Schema = "x"; w.Stop = &l }), "the stop list a word carries: revocation: schema"},
		"carrying a list of no serial": {ring(func(w *Word) { l := list; l.Serial = 0; w.Stop = &l }), "the stop list a word carries: revocation: serial"},
	} {
		w := tc.w
		w.Schema = w.schema()
		if err := w.form(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}

// The sentinel of a fleet's ring numbers every heartbeat anew, at random;
// a sentinel of a policy that names no fleet numbers none.
func TestSentinel_OfARingNumbersEveryHeartbeat(t *testing.T) {
	_, pubs := custodianKeys(t, 3)
	numbers := func(turn *uint64) [][]byte {
		t.Helper()
		r := newRig(t)
		cfg := r.custody(2, pubs)
		cfg.Custody.Turn = turn
		if turn != nil {
			leased(t, cfg.Custody)
		}
		s, err := New(cfg)
		must(t, err)
		var got [][]byte
		for range 5 {
			if _, _, err := s.tick(); err != nil {
				t.Fatal(err)
			}
			h := r.heartbeat()
			got = append(got, h.Nonce)
		}
		return got
	}
	seen := map[string]bool{}
	for _, n := range numbers(inTurn(0)) {
		if len(n) != HeartbeatNonceBytes || seen[string(n)] {
			t.Fatalf("a heartbeat of turn 0 numbered %x, after %d others", n, len(seen))
		}
		seen[string(n)] = true
	}
	for _, n := range numbers(nil) {
		if n != nil {
			t.Fatalf("a heartbeat of no turn numbered %x", n)
		}
	}
}
