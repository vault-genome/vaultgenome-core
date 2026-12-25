// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A fleet server says what it is: the primary of a turn, with the
// custodians' words it went on with; standing by; or halted, with none.
// Anything else is no statement.
func TestStatementSaysWhatItsServerIs(t *testing.T) {
	r := newStatementRig(t)
	word := []byte(`{"index":1}`)
	for name, tc := range map[string]struct {
		edit func(*Statement)
		want string
	}{
		"no role":                 {func(s *Statement) { s.Role = "" }, `says it is ""; it is the primary, standing by or halted`},
		"a role of its own":       {func(s *Statement) { s.Role = "leader" }, `says it is "leader"`},
		"standing by, with words": {func(s *Statement) { s.Words = [][]byte{word} }, "a fleet server standing_by carries 1 custodians' words: words are a primary's"},
		"halted, with words":      {func(s *Statement) { s.Role, s.Words = RoleHalted, [][]byte{word} }, "a fleet server halted carries 1"},
		"a primary of no turn":    {func(s *Statement) { s.Role, s.Turn, s.Words = RolePrimary, nil, [][]byte{word} }, "says of which turn, and carries the custodians' words it went on with"},
		"a primary with no words": {func(s *Statement) { s.Role = RolePrimary }, "says of which turn, and carries the custodians' words it went on with"},
		"an empty word":           {func(s *Statement) { s.Role, s.Words = RolePrimary, [][]byte{word, {}} }, "word 2 of the statement is 0 bytes"},
		"a word too long": {func(s *Statement) {
			s.Role, s.Words = RolePrimary, [][]byte{make([]byte, escrow.MaxWordBytes+1)}
		}, "word 1 of the statement is 65537 bytes"},
		"more words than custodians": {func(s *Statement) {
			s.Role, s.Words = RolePrimary, make([][]byte, keyshare.MaxShares+1)
		}, "carries 256 custodians' words; a policy names at most 255"},
	} {
		s := r.statement(custodianTwo)
		tc.edit(&s)
		_, err := AttestStatement(s, r.server, tee.ProviderSimulated)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, role := range []ServerRole{RoleStandingBy, RoleHalted} {
		s := r.statement(custodianTwo)
		s.Role = role
		got, _, err := ParseStatement(r.said(s), r.answer)
		if err != nil || got.Role != role {
			t.Fatalf("a server %s: %+v, %v", role, got.Role, err)
		}
	}
}

// primaryRig is a statement rig whose custodians give words: fleet server
// 2's sentinel holds them in its turn, and whoever asks holds each to its
// custodian as the policy pins it.
type primaryRig struct {
	*statementRig
	words *rig
	sid   string
}

func newPrimaryRig(t *testing.T) *primaryRig {
	t.Helper()
	r := &primaryRig{statementRig: newStatementRig(t), words: newRig(t)}
	r.answer.PolicySerial, r.answer.PolicySHA256 = testPolicySerial, testPolicySHA256
	_, pubs := custodianKeys(t, 3)
	held := map[uint32]CustodianConfig{}
	for i, pub := range pubs {
		held[uint32(i+1)] = r.words.custodian(i+1, pub).config()
	}
	r.sid = KeyID(r.sentinel.Public())
	r.answer.Threshold = 2
	r.answer.Words = func(index uint32) (WordCheck, bool) {
		m, ok := held[index]
		if !ok {
			return WordCheck{}, false
		}
		return WordCheck{PolicySerial: testPolicySerial, PolicySHA256: testPolicySHA256, Custodian: m.Custodian, Index: index,
			Key: m.Key, Suite: m.Standing.Suite(), Verifier: m.Verifier, Measurements: m.Measurements}, true
	}
	return r
}

// wordOf is custodian i's word to fleet server 2's sentinel in a turn,
// naming the generation the sentinel goes on from, as the custodian gives
// it.
func (r *primaryRig) wordOf(i int, turn uint64, from *RestoredGeneration, edit func(*Word)) []byte {
	r.t.Helper()
	c := r.words.custodians[i]
	w := c.word(r.sid, nil, nil)
	w.Turn, w.Primary, w.Restored = &turn, 2, from
	if edit != nil {
		edit(&w)
	}
	return c.said(w)
}

// primary is fleet server 2's statement that it is the primary of turn,
// with words.
func (r *primaryRig) primary(turn uint64, words ...[]byte) Statement {
	s := r.statement(custodianTwo)
	s.PolicySerial, s.PolicySHA256 = testPolicySerial, testPolicySHA256
	s.Role, s.Turn, s.Words = RolePrimary, &turn, words
	return s
}

// A server that says it is the primary of a turn is taken so only with the
// words of as many custodians as give a key back: each of a custodian the
// policy names, under that custodian's keys and chip, to the statement's
// sentinel in its turn, each custodian once, and all naming the
// generation the move into the turn restored — in the turn the policy takes
// the ring up in, none.
func TestAPrimaryIsTakenOnItsCustodiansWords(t *testing.T) {
	r := newPrimaryRig(t)
	from := &RestoredGeneration{Generation: 4, BundleSHA256: strings.Repeat("e4", 32)}
	one, three := r.wordOf(1, 3, from, nil), r.wordOf(3, 3, from, nil)
	got, _, err := ParseStatement(r.said(r.primary(3, one, three)), r.answer)
	if err != nil || got.Role != RolePrimary || *got.Turn != 3 || len(got.Words) != 2 {
		t.Fatalf("the primary of turn 3 on the words of custodians one and three: %+v, %v", got, err)
	}
	// Turn 0: the words name no restore.
	zero := r.primary(0, r.wordOf(1, 0, nil, nil), r.wordOf(2, 0, nil, nil))
	if _, _, err := ParseStatement(r.said(zero), r.answer); err != nil {
		t.Fatalf("the primary of turn 0: %v", err)
	}

	other := &RestoredGeneration{Generation: 5, BundleSHA256: from.BundleSHA256}
	for name, tc := range map[string]struct {
		s    Statement
		want string
	}{
		"one word of the two":          {r.primary(3, one), "it carries the words of 1 custodians; it takes 2 to give a key back"},
		"one custodian's word twice":   {r.primary(3, one, r.wordOf(1, 3, from, nil)), "custodian 1's word is carried twice"},
		"a word of another turn":       {r.primary(3, one, r.wordOf(3, 2, from, nil)), "word 2: "},
		"a word to another sentinel":   {r.primary(3, one, r.wordOf(3, 3, from, func(w *Word) { w.Sentinel = KeyID(r.asking.Public()) })), "word 2: "},
		"a word of another restore":    {r.primary(3, one, r.wordOf(3, 3, other, nil)), "custodian 3's word names generation 5"},
		"a word of no restore":         {r.primary(3, one, r.wordOf(3, 3, nil, nil)), "takes the ring up in turn 0 a word of a later turn names the generation the move restored"},
		"a restore in turn 0":          {r.primary(0, r.wordOf(1, 0, nil, nil), r.wordOf(3, 0, from, nil)), "and one of that turn none"},
		"a custodian the policy lacks": {r.primary(3, one, r.wordOf(3, 3, from, func(w *Word) { w.Index = 9 })), "word 2 is of a custodian in place 9, which the policy has not"},
		"a word under another's index": {r.primary(3, one, r.wordOf(3, 3, from, func(w *Word) { w.Index = 2 })), "word 2: "},
		"no word at all":               {r.primary(3, []byte("not a word")), "word 1 is no custodian's word"},
	} {
		if _, _, err := ParseStatement(r.said(tc.s), r.answer); err == nil || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), "says it is the primary of turn") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One who holds a custodian's word to nothing takes no server for the
	// primary.
	blind := r.answer
	blind.Words = nil
	if _, _, err := ParseStatement(r.said(r.primary(3, one, three)), blind); err == nil || !strings.Contains(err.Error(), "holds a custodian's word to nothing") {
		t.Fatalf("an asker that holds no words: %v", err)
	}
	// Nor does one that would take a primary on no words at all.
	none := r.answer
	none.Threshold = 0
	if _, _, err := ParseStatement(r.said(r.primary(3, one, three)), none); err == nil || !strings.Contains(err.Error(), "holds a custodian's word to nothing") {
		t.Fatalf("an asker whose policy takes no words to give a key back: %v", err)
	}
	// A statement is read within what the policy's threshold of words takes:
	// three of the longest words are more than two take, and four are
	// within what four take.
	big := bytes.Repeat([]byte("w"), escrow.MaxWordBytes)
	raw := r.said(r.primary(3, big, big, big))
	if _, _, err := ParseStatement(raw, r.answer); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("a statement of %d bytes under a threshold of 2: %v", len(raw), err)
	}
	four := r.answer
	four.Threshold = 4
	raw = r.said(r.primary(3, big, big, big, big))
	if _, _, err := ParseStatement(raw, four); err == nil || strings.Contains(err.Error(), "at most") || !strings.Contains(err.Error(), "word 1 is no custodian's word") {
		t.Fatalf("a statement of %d bytes with four words under a threshold of 4: %v", len(raw), err)
	}
	// And read again from a record within the same.
	long := bytes.Repeat([]byte("w"), 40<<10)
	raw = r.said(r.primary(3, long, long))
	if len(raw) <= MaxStatementBytes {
		t.Fatalf("a primary's statement with two words of 40 KiB is %d bytes", len(raw))
	}
	if read, err := ReadStatement(raw, r.sentinel.Public(), 2); err != nil || read.Role != RolePrimary || len(read.Words) != 2 {
		t.Fatalf("a primary's statement of %d bytes read again: %+v, %v", len(raw), read.Role, err)
	}
	if n := StatementBytesFor(2); n != MaxStatementBytes+2*statementWordBytes || StatementBytesFor(-1) != MaxStatementBytes {
		t.Fatalf("the bound for a threshold of 2 is %d", n)
	}
}
