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
)

// signsAs is custodian i of the ring signing under its signing key.
func (r *ring) signsAs(i int) func(msg []byte) ([]byte, error) {
	c := r.custodians[i-1]
	return func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) }
}

// asksFor is custodian from's question for the board of custodian to, as
// it would sign it; edit changes it before it is signed.
func (r *ring) asksFor(from, to int, edit ...func(*BoardQuery)) BoardQuery {
	r.t.Helper()
	return r.asksBy(r.custodians[from-1], r.pol.Custody.Custodians[from-1], to, edit...)
}

// asksBy is asksFor for any machine of the set in force: c asks as m, from
// the place m names.
func (r *ring) asksBy(c *custodian, m Custodian, to int, edit ...func(*BoardQuery)) BoardQuery {
	r.t.Helper()
	q := BoardQuery{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), To: uint32(to),
		Asker: sentinel.Asker{Custodian: m.SigningKeyID, Index: m.Index}, Nonce: bytes.Repeat([]byte{byte(m.Index)}, tee.NonceMinBytes), At: t0}
	for _, e := range edit {
		e(&q)
	}
	signed, err := SignBoardQuery(q, m.SigningKey(), func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) })
	must(r.t, err)
	return signed
}

// questionOf is a question of custodian from for the board of custodian
// to, whatever it says: signed under from's key with no look at its form.
func (r *ring) questionOf(from, to int, edit ...func(*BoardQuery)) []byte {
	r.t.Helper()
	m := r.pol.Custody.Custodians[from-1]
	q := BoardQuery{Schema: BoardQuerySchema, PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), To: uint32(to),
		Asker: sentinel.Asker{Custodian: m.SigningKeyID, Index: m.Index}, Nonce: bytes.Repeat([]byte{byte(from)}, tee.NonceMinBytes), At: t0,
		Alg: crypto.RecordAlg(m.SigningKey().Suite)}
	for _, e := range edit {
		e(&q)
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	must(r.t, err)
	q.Signature, err = r.signsAs(from)(msg)
	must(r.t, err)
	raw, err := EncodeBoardQuery(q)
	must(r.t, err)
	return raw
}

// boardOf is a board of custodian i as it would give it to q, whatever it
// says: signed under i's key with no look at its form.
func (r *ring) boardOf(i int, q BoardQuery, edit ...func(*SignedBoard)) []byte {
	r.t.Helper()
	return r.boardBy(r.custodians[i-1], r.pol.Custody.Custodians[i-1], q, edit...)
}

// boardBy is boardOf for any machine of the set in force: c signs it as m,
// in the place m names.
func (r *ring) boardBy(c *custodian, m Custodian, q BoardQuery, edit ...func(*SignedBoard)) []byte {
	r.t.Helper()
	b := SignedBoard{Schema: BoardSchema, PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()),
		Custodian: m.SigningKeyID, Index: m.Index, Asker: q.Asker, Nonce: q.Nonce, Turn: 4, Primary: 1, At: t0.Add(time.Minute),
		Lines: []SignedLine{{Server: 1, Failed: FilterPrimary}, {Server: 2, Score: 93}, {Server: 3, Failed: FilterCopy}},
		Alg:   crypto.RecordAlg(m.SigningKey().Suite)}
	for _, e := range edit {
		e(&b)
	}
	msg, err := crypto.CanonicalJSON(b.unsigned())
	must(r.t, err)
	b.Signature, err = c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg)
	must(r.t, err)
	raw, err := EncodeBoard(b)
	must(r.t, err)
	return raw
}

// changed is a document with one of its fields changed after it was
// signed.
func changed(t *testing.T, raw []byte, change func(doc map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	must(t, json.Unmarshal(raw, &doc))
	change(doc)
	out, err := json.Marshal(doc)
	must(t, err)
	return out
}

// theView is a board as its custodian counted it: the primary, a server
// that passed and one that did not.
func theView() BoardView {
	return BoardView{Turn: 4, Primary: 1, At: t0.Add(time.Minute), Lines: []BoardLine{
		{Server: 1, Failed: FilterPrimary, Why: "it is the primary of the turn"},
		{Server: 2, Score: 93, Parts: ScoreParts{33333, 20000, 20000, 20000}},
		{Server: 3, Failed: FilterCopy, Why: "it holds no generation whole"},
	}}
}

// A custodian asks another for its board with a number of its own, under
// its signing key; the board answers that question, under the signing key
// of the custodian whose it is, and says every server's score and the
// filter a server did not pass — and nothing more of why.
func TestBoardDocuments_AQuestionAndTheBoardThatAnswersIt(t *testing.T) {
	r := newRing(t)
	q := r.asksFor(1, 2)
	raw, err := EncodeBoardQuery(q)
	must(t, err)
	asked, err := ParseBoardQuery(raw, r.pol, r.pol.Custody.Custodians, 2)
	must(t, err)
	if !reflect.DeepEqual(asked, q) || asked.Schema != BoardQuerySchema || asked.To != 2 || asked.Asker.Index != 1 || len(asked.Signature) == 0 {
		t.Fatalf("the question as custodian 2 took it: %+v; as it was signed: %+v", asked, q)
	}

	two := r.pol.Custody.Custodians[1]
	board, err := SignBoard(r.pol, theView(), asked, two, r.signsAs(2))
	must(t, err)
	given, err := EncodeBoard(board)
	must(t, err)
	taken, err := ParseBoard(given, r.pol, r.pol.Custody.Custodians, 2, q)
	must(t, err)
	want := []SignedLine{{Server: 1, Failed: FilterPrimary}, {Server: 2, Score: 93}, {Server: 3, Failed: FilterCopy}}
	if !reflect.DeepEqual(taken, board) || taken.Schema != BoardSchema || taken.Custodian != two.SigningKeyID || taken.Index != 2 ||
		taken.Asker != q.Asker || !bytes.Equal(taken.Nonce, q.Nonce) || taken.Turn != 4 || taken.Primary != 1 || !taken.At.Equal(t0.Add(time.Minute)) ||
		!reflect.DeepEqual(taken.Lines, want) || len(taken.Signature) == 0 {
		t.Fatalf("the board as custodian 1 took it: %+v", taken)
	}
	if strings.Contains(string(given), "it holds no generation whole") || strings.Contains(string(given), "33333") {
		t.Errorf("a board as it is given says why, or the parts of a score:\n%s", given)
	}
	// The same board is no answer to the question of another custodian, nor
	// to this custodian's next question.
	if _, err := ParseBoard(given, r.pol, r.pol.Custody.Custodians, 2, r.asksFor(3, 2)); err == nil || !strings.Contains(err.Error(), "answers another question") {
		t.Errorf("a board given to custodian 1, taken by custodian 3: %v", err)
	}
	if _, err := ParseBoard(given, r.pol, r.pol.Custody.Custodians, 2, r.asksFor(1, 2, func(q *BoardQuery) { q.Nonce = bytes.Repeat([]byte{9}, tee.NonceMinBytes) })); err == nil || !strings.Contains(err.Error(), "answers another question") {
		t.Errorf("a board given to one question, taken for the next: %v", err)
	}
}

// A question for a board is taken from a custodian of the policy, under
// its key, to the custodian asked, and as it was signed.
func TestParseBoardQuery_Refusals(t *testing.T) {
	r := newRing(t)
	good := func() []byte {
		raw, err := EncodeBoardQuery(r.asksFor(1, 2))
		must(t, err)
		return raw
	}
	encoded := func(q BoardQuery) []byte {
		raw, err := EncodeBoardQuery(q)
		must(t, err)
		return raw
	}
	one := r.pol.Custody.Custodians[0]
	underAnotherKey, err := SignBoardQuery(BoardQuery{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), To: 2,
		Asker: sentinel.Asker{Custodian: one.SigningKeyID, Index: 1}, Nonce: bytes.Repeat([]byte{1}, tee.NonceMinBytes), At: t0}, one.SigningKey(), r.signsAs(3))
	must(t, err)
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"under the serial after":                  {encoded(r.asksFor(1, 2, func(q *BoardQuery) { q.PolicySerial++ })), "the question is under policy serial"},
		"under another policy":                    {encoded(r.asksFor(1, 2, func(q *BoardQuery) { q.PolicySHA256 = strings.Repeat("0", 64) })), "the question is under policy serial"},
		"to another custodian":                    {encoded(r.asksFor(1, 3)), "the question is to custodian 3; this is custodian 2"},
		"from a key the policy has not":           {encoded(r.asksFor(1, 2, func(q *BoardQuery) { q.Asker.Custodian = "someone-else" })), "is no custodian of the set in force under policy serial"},
		"from a custodian's key at another place": {encoded(r.asksFor(1, 2, func(q *BoardQuery) { q.Asker.Index = 3 })), "is no custodian of the set in force under policy serial"},
		"signed under another custodian's key":    {encoded(underAnotherKey), "the question's signature does not verify"},
		"with another number than was signed":     {changed(t, good(), func(d map[string]any) { d["nonce"] = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=" }), "the question's signature does not verify"},
		"with another time than was signed":       {changed(t, good(), func(d map[string]any) { d["at"] = "2026-09-15T01:00:01Z" }), "the question's signature does not verify"},
		// Each of these is signed as it stands, under its asker's key: what
		// refuses it is its form.
		"of another schema":                 {r.questionOf(1, 2, func(q *BoardQuery) { q.Schema = BoardSchema }), "schema"},
		"under no policy":                   {r.questionOf(1, 2, func(q *BoardQuery) { q.PolicySerial = 0 }), "names the policy it is under"},
		"under a digest too short":          {r.questionOf(1, 2, func(q *BoardQuery) { q.PolicySHA256 = "abc123" }), "names the policy it is under"},
		"under a digest in capitals":        {r.questionOf(1, 2, func(q *BoardQuery) { q.PolicySHA256 = strings.Repeat("A", 64) }), "names the policy it is under"},
		"to no custodian":                   {r.questionOf(1, 2, func(q *BoardQuery) { q.To = 0 }), "names the custodian asked"},
		"from a fleet server":               {r.questionOf(1, 2, func(q *BoardQuery) { q.Asker = sentinel.Asker{Server: 2} }), "is asked for by a custodian"},
		"from a custodian that is a server": {r.questionOf(1, 2, func(q *BoardQuery) { q.Asker.Server = 2 }), "is asked for by a custodian"},
		"from a custodian with no key":      {r.questionOf(1, 2, func(q *BoardQuery) { q.Asker.Custodian = "" }), "is asked for by a custodian"},
		"from a custodian with no place":    {r.questionOf(1, 2, func(q *BoardQuery) { q.Asker.Index = 0 }), "is asked for by a custodian"},
		"from the custodian asked":          {r.questionOf(2, 2), "asks itself for its board"},
		"with a short number":               {r.questionOf(1, 2, func(q *BoardQuery) { q.Nonce = bytes.Repeat([]byte{1}, tee.NonceMinBytes-1) }), "a question's number is"},
		"with a long number":                {r.questionOf(1, 2, func(q *BoardQuery) { q.Nonce = bytes.Repeat([]byte{1}, MaxBoardNonce+1) }), "a question's number is"},
		"with no time":                      {r.questionOf(1, 2, func(q *BoardQuery) { q.At = time.Time{} }), "says when it was asked"},
		"with a field a question has not":   {changed(t, good(), func(d map[string]any) { d["urgent"] = true }), "decode"},
		"with more after it":                {append(good(), []byte("{}")...), "trailing data"},
		"too long":                          {append(good(), bytes.Repeat([]byte(" "), MaxBoardBytes)...), "are at most"},
		"that is no document":               {[]byte("board, please"), "decode"},
	} {
		if q, err := ParseBoardQuery(tc.raw, r.pol, r.pol.Custody.Custodians, 2); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(q, BoardQuery{}) {
			t.Errorf("%s: %+v, %v; want %q", name, q, err, tc.want)
		}
	}
	// What is not signed: a question of no form, and one with no way to
	// sign it.
	for name, tc := range map[string]struct {
		edit func(*BoardQuery)
		want string
	}{
		"to no custodian":          {func(q *BoardQuery) { q.To = 0 }, "names the custodian asked"},
		"from a fleet server":      {func(q *BoardQuery) { q.Asker = sentinel.Asker{Server: 2} }, "is asked for by a custodian"},
		"from the custodian asked": {func(q *BoardQuery) { q.To = 1 }, "asks itself for its board"},
		"with a short number":      {func(q *BoardQuery) { q.Nonce = []byte{1} }, "a question's number is"},
		"with no time":             {func(q *BoardQuery) { q.At = time.Time{} }, "says when it was asked"},
		"under no policy":          {func(q *BoardQuery) { q.PolicySerial = 0 }, "names the policy it is under"},
	} {
		q := BoardQuery{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), To: 2,
			Asker: sentinel.Asker{Custodian: one.SigningKeyID, Index: 1}, Nonce: bytes.Repeat([]byte{1}, tee.NonceMinBytes), At: t0}
		tc.edit(&q)
		if got, err := SignBoardQuery(q, one.SigningKey(), r.signsAs(1)); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(got, BoardQuery{}) {
			t.Errorf("signing a question %s: %v; want %q", name, err, tc.want)
		}
	}
	q := BoardQuery{PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), To: 2,
		Asker: sentinel.Asker{Custodian: one.SigningKeyID, Index: 1}, Nonce: bytes.Repeat([]byte{1}, tee.NonceMinBytes), At: t0}
	if _, err := SignBoardQuery(q, one.SigningKey(), nil); err == nil || !strings.Contains(err.Error(), "is signed under its asker's key") {
		t.Errorf("a question with nothing to sign it: %v", err)
	}
	if _, err := SignBoardQuery(q, one.SigningKey(), func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }); err == nil || !strings.Contains(err.Error(), "sign the question for a board: the key is gone") {
		t.Errorf("a question whose signing failed: %v", err)
	}
}

// A board is taken from the custodian asked, under its key and the policy,
// of the policy's fleet, in answer to the question, and as it was signed.
func TestParseBoard_Refusals(t *testing.T) {
	r := newRing(t)
	q := r.asksFor(1, 2)
	if _, err := ParseBoard(r.boardOf(2, q), r.pol, r.pol.Custody.Custodians, 2, q); err != nil {
		t.Fatalf("a board as it is given: %v", err)
	}
	three := r.pol.Custody.Custodians[2]
	lines := func(l ...SignedLine) func(*SignedBoard) { return func(b *SignedBoard) { b.Lines = l } }
	for name, tc := range map[string]struct {
		raw  []byte
		from uint32
		want string
	}{
		"under the serial after":                {r.boardOf(2, q, func(b *SignedBoard) { b.PolicySerial++ }), 2, "the board is under policy serial"},
		"under another policy":                  {r.boardOf(2, q, func(b *SignedBoard) { b.PolicySHA256 = strings.Repeat("0", 64) }), 2, "the board is under policy serial"},
		"another custodian's":                   {r.boardOf(3, q), 2, "the board is custodian 3's"},
		"under another key's name":              {r.boardOf(2, q, func(b *SignedBoard) { b.Custodian = three.SigningKeyID }), 2, "the board is custodian 2's"},
		"at another place":                      {r.boardOf(2, q, func(b *SignedBoard) { b.Index = 3 }), 2, "the board is custodian 3's"},
		"signed under another custodian's key":  {r.boardOf(3, q, func(b *SignedBoard) { b.Custodian, b.Index = r.pol.Custody.Custodians[1].SigningKeyID, 2 }), 2, "the board's signature does not verify under the key of custodian 2"},
		"of a custodian the policy has not":     {r.boardOf(2, q), 9, "has no custodian at place 9"},
		"to another asker":                      {r.boardOf(2, q, func(b *SignedBoard) { b.Asker.Index = 3 }), 2, "answers another question"},
		"to another number":                     {r.boardOf(2, q, func(b *SignedBoard) { b.Nonce = bytes.Repeat([]byte{7}, tee.NonceMinBytes) }), 2, "answers another question"},
		"with a server missing":                 {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 93})), 2, "a board of 2 lines under a policy whose fleet is 3 servers"},
		"with a server the fleet has not":       {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 93}, SignedLine{Server: 4, Score: 5})), 2, "line 3 of the board is of fleet server 4"},
		"with a server more than the fleet has": {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 93}, SignedLine{Server: 3, Score: 5}, SignedLine{Server: 4, Score: 5})), 2, "a board of 4 lines under a policy whose fleet is 3 servers"},
		"with its lines out of order":           {r.boardOf(2, q, lines(SignedLine{Server: 2, Score: 93}, SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 3, Score: 5})), 2, "line 1 of the board is of fleet server 2; the policy's fleet has server 1 there"},
		"with a server twice":                   {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 93}, SignedLine{Server: 2, Score: 5})), 2, "line 3 of the board is of fleet server 2; the policy's fleet has server 3 there"},
		"with a server of no index":             {r.boardOf(2, q, lines(SignedLine{Server: 0, Score: 93}, SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 3, Score: 5})), 2, "line 1 of the board is of fleet server 0; the policy's fleet has server 1 there"},
		"with a score over 100":                 {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 101}, SignedLine{Server: 3, Score: 5})), 2, "has the score 101 on the board"},
		"with a score below 0":                  {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: -1}, SignedLine{Server: 3, Score: 5})), 2, "has the score -1 on the board"},
		"with a score of 0 and no filter":       {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2}, SignedLine{Server: 3, Score: 5})), 2, "fleet server 2 on the board: a server that did not pass a filter has the score 0 and the filter's name"},
		"with a score and a filter":             {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Score: 93, Failed: FilterCopy}, SignedLine{Server: 3, Score: 5})), 2, "fleet server 2 on the board: a server that did not pass a filter has the score 0 and the filter's name"},
		"with a filter that is none":            {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Failed: "luck"}, SignedLine{Server: 3, Score: 5})), 2, `did not pass "luck", which is no filter of a board`},
		"whose primary has a score":             {r.boardOf(2, q, lines(SignedLine{Server: 1, Score: 50}, SignedLine{Server: 2, Score: 93}, SignedLine{Server: 3, Score: 5})), 2, "its line of fleet server 1 does not agree"},
		"with another server named the primary": {r.boardOf(2, q, lines(SignedLine{Server: 1, Failed: FilterPrimary}, SignedLine{Server: 2, Failed: FilterPrimary}, SignedLine{Server: 3, Score: 5})), 2, "its line of fleet server 2 does not agree"},
		"of a primary it has no line of":        {r.boardOf(2, q, func(b *SignedBoard) { b.Primary = 9 }), 2, "its line of fleet server 1 does not agree"},
		"of a primary that is none of its servers": {r.boardOf(2, q, func(b *SignedBoard) {
			b.Primary, b.Lines = 9, []SignedLine{{Server: 1, Score: 50}, {Server: 2, Score: 93}, {Server: 3, Score: 5}}
		}), 2, "names fleet server 9 as the primary of its turn, and has no line of it"},
		"with no lines":                       {r.boardOf(2, q, lines()), 2, "has no line of it"},
		"of no custodian":                     {r.boardOf(2, q, func(b *SignedBoard) { b.Custodian = "" }), 2, "names the custodian whose it is"},
		"of no place":                         {r.boardOf(2, q, func(b *SignedBoard) { b.Index = 0 }), 2, "names the custodian whose it is"},
		"to a fleet server":                   {r.boardOf(2, q, func(b *SignedBoard) { b.Asker = sentinel.Asker{Server: 2} }), 2, "answers another question"},
		"to the asker as a fleet server":      {r.boardOf(2, q, func(b *SignedBoard) { b.Asker.Server = 2 }), 2, "answers another question"},
		"to another key at the asker's place": {r.boardOf(2, q, func(b *SignedBoard) { b.Asker.Custodian = three.SigningKeyID }), 2, "answers another question"},
		"to no number":                        {r.boardOf(2, q, func(b *SignedBoard) { b.Nonce = nil }), 2, "answers another question"},
		"to a number one byte longer":         {r.boardOf(2, q, func(b *SignedBoard) { b.Nonce = append(bytes.Clone(q.Nonce), 0) }), 2, "answers another question"},
		"with no time":                        {r.boardOf(2, q, func(b *SignedBoard) { b.At = time.Time{} }), 2, "says when it was counted"},
		"under no policy":                     {r.boardOf(2, q, func(b *SignedBoard) { b.PolicySerial = 0 }), 2, "names the policy it is under"},
		"of another schema":                   {r.boardOf(2, q, func(b *SignedBoard) { b.Schema = BoardQuerySchema }), 2, "schema"},
		"with another score than was signed":  {changed(t, r.boardOf(2, q), func(d map[string]any) { d["lines"].([]any)[1].(map[string]any)["score"] = 94 }), 2, "the board's signature does not verify"},
		"with another turn than was signed":   {changed(t, r.boardOf(2, q), func(d map[string]any) { d["turn"] = 5 }), 2, "the board's signature does not verify"},
		"with a field a board has not":        {changed(t, r.boardOf(2, q), func(d map[string]any) { d["note"] = "trust me" }), 2, "decode"},
		"with a line's field a board has not": {changed(t, r.boardOf(2, q), func(d map[string]any) { d["lines"].([]any)[1].(map[string]any)["why"] = "it is the best" }), 2, "decode"},
		"with more after it":                  {append(r.boardOf(2, q), []byte("{}")...), 2, "trailing data"},
		"too long":                            {append(r.boardOf(2, q), bytes.Repeat([]byte(" "), MaxBoardBytes)...), 2, "are at most"},
	} {
		if b, err := ParseBoard(tc.raw, r.pol, r.pol.Custody.Custodians, tc.from, q); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(b, SignedBoard{}) {
			t.Errorf("%s: %+v, %v; want %q", name, b, err, tc.want)
		}
	}
	// Under a policy with no custodians there is nobody a board is taken
	// from.
	if _, err := ParseBoard(r.boardOf(2, q), Policy{Serial: r.pol.Serial}, nil, 2, q); err == nil || !strings.Contains(err.Error(), "has no custodian at place 2") {
		t.Errorf("a board taken under a policy with no custodians: %v", err)
	}
}

// What is not signed as a board: with nothing to sign it, under a policy
// with no fleet, and a view that is not of the policy's fleet or does not
// hold together.
func TestSignBoard_Refusals(t *testing.T) {
	r := newRing(t)
	q, two := r.asksFor(1, 2), r.pol.Custody.Custodians[1]
	short, twoPrimaries := theView(), theView()
	short.Lines = short.Lines[:2]
	twoPrimaries.Lines[1] = BoardLine{Server: 2, Failed: FilterPrimary}
	for name, tc := range map[string]struct {
		pol  Policy
		view BoardView
		sign func([]byte) ([]byte, error)
		want string
	}{
		"nothing to sign it":       {r.pol, theView(), nil, "is signed under its custodian's key"},
		"a policy with no fleet":   {newQuorum(t).pol, theView(), r.signsAs(2), "names no fleet: there is no board to give"},
		"a view short of a server": {r.pol, short, r.signsAs(2), "a board of 2 lines under a policy whose fleet is 3 servers"},
		"a view of two primaries":  {r.pol, twoPrimaries, r.signsAs(2), "its line of fleet server 2 does not agree"},
		"a key that does not sign": {r.pol, theView(), func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }, "sign the board: the key is gone"},
	} {
		if b, err := SignBoard(tc.pol, tc.view, q, two, tc.sign); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(b, SignedBoard{}) {
			t.Errorf("%s: %+v, %v; want %q", name, b, err, tc.want)
		}
	}
}
