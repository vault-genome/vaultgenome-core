// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// statementRig is fleet server 2, which is asked, and the two askers its
// policy names — custodian 2 and fleet server 3 — with what each side
// holds the other's document to.
type statementRig struct {
	t         *testing.T
	custodian *crypto.SigningKey // custodian 2's signing key
	asking    *crypto.SigningKey // the sentinel key of fleet server 3
	sentinel  *crypto.SigningKey // the sentinel key of fleet server 2
	server    *tee.Simulated     // the TEE of fleet server 2
	asked     StatementQueryCheck
	answer    StatementCheck // as custodian 2 holds the statement
}

var (
	custodianTwo = Asker{Custodian: "custodian-2", Index: 2}
	serverThree  = Asker{Server: 3}
)

func newStatementRig(t *testing.T) *statementRig {
	t.Helper()
	return newStatementRigUnder(t, crypto.SuiteEd25519)
}

// newStatementRigUnder is the rig with every key of the given suite.
func newStatementRigUnder(t *testing.T, suite crypto.SignatureSuite) *statementRig {
	t.Helper()
	r := &statementRig{t: t}
	var err error
	for _, key := range []**crypto.SigningKey{&r.custodian, &r.asking, &r.sentinel} {
		*key, err = crypto.GenerateSigningKey(suite, nil)
		must(t, err)
	}
	r.server, err = tee.NewSimulated([]byte("fleet-server-v1"), bytes.Repeat([]byte{0x52}, 32))
	must(t, err)
	policy := strings.Repeat("cd", 32)
	r.asked = StatementQueryCheck{PolicySerial: 7, PolicySHA256: policy, Server: 2,
		Custodian: func(kid string) (crypto.SuitePublicKey, uint32, bool) {
			return r.custodian.Public(), 2, kid == "custodian-2"
		},
		FleetServer: func(index uint32) (crypto.SuitePublicKey, bool) { return r.asking.Public(), index == 3 },
	}
	r.answer = StatementCheck{PolicySerial: 7, PolicySHA256: policy, Server: 2, SentinelKey: r.sentinel.Public(),
		Asker: custodianTwo, Nonce: bytes.Repeat([]byte{0x5a}, tee.NonceMinBytes),
		Verifier: tee.NewSimulatedVerifier(r.server.PublicKey(), r.server.Measurement())}
	return r
}

// keyOf is the key the policy names for an asker of the rig's.
func (r *statementRig) keyOf(a Asker) *crypto.SigningKey {
	if a.Server != 0 {
		return r.asking
	}
	return r.custodian
}

// query is an asker's question to fleet server 2, not yet signed.
func (r *statementRig) query(a Asker) StatementQuery {
	return StatementQuery{
		PolicySerial: r.asked.PolicySerial, PolicySHA256: r.asked.PolicySHA256, Server: 2,
		Asker: a, SigningKey: SigningKeyDigest(r.keyOf(a).Public()),
		Nonce: r.answer.Nonce, At: time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC),
	}
}

func (r *statementRig) signed(q StatementQuery) []byte {
	r.t.Helper()
	key := r.keyOf(q.Asker)
	q, err := SignStatementQuery(q, key.Public(), key.Sign)
	must(r.t, err)
	raw, err := EncodeStatementQuery(q)
	must(r.t, err)
	return raw
}

// statement is what fleet server 2 says of itself to an asker, not yet
// attested or signed: it knows turn 3, its sentinel holds stop list 9, it
// holds generation 4 whole, and its machine has eight processors and one
// accelerator.
func (r *statementRig) statement(a Asker) Statement {
	turn, stop := uint64(3), uint64(9)
	return Statement{
		PolicySerial: r.answer.PolicySerial, PolicySHA256: r.answer.PolicySHA256, Server: 2, Sentinel: KeyID(r.sentinel.Public()),
		Asker: a, Nonce: r.answer.Nonce, At: time.Date(2026, 12, 13, 8, 0, 1, 0, time.UTC),
		Turn: &turn, StopSerial: &stop, Role: RoleStandingBy,
		Whole: &HeldWhole{Generation: 4, KeyID: genomeKeyID(4), BundleSHA256: strings.Repeat("4", 64), SealedAt: time.Date(2026, 12, 13, 7, 59, 0, 0, time.UTC)},
		Machine: &machine.Resources{Processors: 8, ProcessorModel: "AMD EPYC 7B13", MemoryBytes: 32 << 30, MemoryFreeBytes: 24 << 30, RoomBytes: 500 << 30, RoomFreeBytes: 400 << 30,
			Accelerators: []machine.Accelerator{{Address: "0000:00:05.0", Class: "030200", Vendor: "bbbb", Device: "0003"}}},
	}
}

// made is the statement under the server's chip and then under its
// sentinel's key.
func (r *statementRig) made(s Statement) Statement {
	r.t.Helper()
	s, err := AttestStatement(s, r.server, tee.ProviderSimulated)
	must(r.t, err)
	s, err = SignStatement(s, r.sentinel)
	must(r.t, err)
	return s
}

func (r *statementRig) said(s Statement) []byte {
	r.t.Helper()
	raw, err := EncodeStatement(r.made(s))
	must(r.t, err)
	return raw
}

// One the policy names asks — a custodian under its signing key, a server
// of the fleet under its sentinel's —, the server answers under its chip
// and its sentinel's key, and the asker takes the statement: what the
// server says of itself, and the measurement it was attested at.
func TestStatementIsAskedAndAnswered(t *testing.T) {
	r := newStatementRig(t)
	for _, asker := range []Asker{custodianTwo, serverThree} {
		q, err := ParseStatementQuery(r.signed(r.query(asker)), r.asked)
		must(t, err)
		if q.Schema != StatementQuerySchema || q.Asker != asker || q.Server != 2 || !bytes.Equal(q.Nonce, r.answer.Nonce) {
			t.Fatalf("the question of %s as the server read it: %+v", asker, q)
		}

		check := r.answer
		check.Asker = asker
		s, m, err := ParseStatement(r.said(r.statement(asker)), check)
		must(t, err)
		if s.Schema != StatementSchema || s.Server != 2 || s.Asker != asker || s.Sentinel != KeyID(r.sentinel.Public()) || !bytes.Equal(m, r.server.Measurement()) ||
			s.Turn == nil || *s.Turn != 3 || s.StopSerial == nil || *s.StopSerial != 9 ||
			s.Whole == nil || s.Whole.Generation != 4 || s.Whole.KeyID != genomeKeyID(4) || !s.Whole.SealedAt.Equal(time.Date(2026, 12, 13, 7, 59, 0, 0, time.UTC)) ||
			s.Machine == nil || s.Machine.Processors != 8 || s.Machine.ProcessorModel != "AMD EPYC 7B13" || len(s.Machine.Accelerators) != 1 || s.Machine.RoomFreeBytes != 400<<30 {
			t.Fatalf("the statement to %s as it was read: %+v at %x", asker, s, m)
		}
		sum := sha256.Sum256(s.Attestation.Evidence)
		if s.EvidenceSHA256() != hex.EncodeToString(sum[:]) || (Statement{}).EvidenceSHA256() != "" {
			t.Fatalf("the name of the statement's report: %q", s.EvidenceSHA256())
		}
	}

	// A server that knows no turn, whose sentinel holds no stop list, that
	// holds no generation whole and whose system does not say what the
	// machine has says none of them, and is believed.
	bare := r.statement(custodianTwo)
	bare.Turn, bare.StopSerial, bare.Whole, bare.Machine = nil, nil, nil, nil
	raw := r.said(bare)
	for _, field := range []string{`"turn"`, `"stop_serial"`, `"whole"`, `"machine"`} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatalf("a statement that says nothing of it carries %s", field)
		}
	}
	s, _, err := ParseStatement(raw, r.answer)
	must(t, err)
	if s.Turn != nil || s.StopSerial != nil || s.Whole != nil || s.Machine != nil {
		t.Fatalf("a statement that says the least was read as %+v", s)
	}

	// Turn 0 is a turn, and is said.
	first := r.statement(custodianTwo)
	*first.Turn = 0
	if s, _, err = ParseStatement(r.said(first), r.answer); err != nil || s.Turn == nil || *s.Turn != 0 {
		t.Fatalf("a statement of turn 0: %+v, %v", s.Turn, err)
	}
}

// A question is one the policy names's, under its key, to this server, or
// it is none.
func TestStatementQueryRefusals(t *testing.T) {
	r := newStatementRig(t)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)

	// What is not signed.
	const one = "who asks a fleet server is one custodian"
	for name, tc := range map[string]struct {
		edit func(*StatementQuery)
		want string
	}{
		"no policy":                       {func(q *StatementQuery) { q.PolicySerial = 0 }, "names the policy it is under"},
		"a digest that is none":           {func(q *StatementQuery) { q.PolicySHA256 = "abc" }, "names the policy it is under"},
		"no server":                       {func(q *StatementQuery) { q.Server = 0 }, "an index is 1 to 255"},
		"a server past the last":          {func(q *StatementQuery) { q.Server = MaxFleetIndex + 1 }, "an index is 1 to 255"},
		"no signing key":                  {func(q *StatementQuery) { q.SigningKey = "" }, "names the key it is signed under"},
		"a short number":                  {func(q *StatementQuery) { q.Nonce = q.Nonce[:tee.NonceMinBytes-1] }, "a question's number is"},
		"a long number":                   {func(q *StatementQuery) { q.Nonce = make([]byte, MaxStatementNonce+1) }, "a question's number is"},
		"no time":                         {func(q *StatementQuery) { q.At = time.Time{} }, "says when it was asked"},
		"nobody asks":                     {func(q *StatementQuery) { q.Asker = Asker{} }, one},
		"a custodian with no place":       {func(q *StatementQuery) { q.Asker.Index = 0 }, one},
		"a custodian past the last place": {func(q *StatementQuery) { q.Asker.Index = keyshare.MaxShares + 1 }, one},
		"a place with no custodian":       {func(q *StatementQuery) { q.Asker.Custodian = "" }, one},
		"a long custodian":                {func(q *StatementQuery) { q.Asker.Custodian = strings.Repeat("c", maxWordCustodian+1) }, one},
		"a custodian and a server":        {func(q *StatementQuery) { q.Asker.Server = 3 }, one},
		"a server and a place":            {func(q *StatementQuery) { q.Asker = Asker{Server: 3, Index: 2} }, one},
		"a server and a custodian's name": {func(q *StatementQuery) { q.Asker = Asker{Server: 3, Custodian: "custodian-2"} }, one},
		"a server past the last asks":     {func(q *StatementQuery) { q.Asker = Asker{Server: MaxFleetIndex + 1} }, one},
		"the server asks itself":          {func(q *StatementQuery) { q.Asker = Asker{Server: 2} }, "fleet server 2 is asked by itself"},
		"another key's name":              {func(q *StatementQuery) { q.SigningKey = SigningKeyDigest(other.Public()) }, "the question names the signing key"},
	} {
		q := r.query(custodianTwo)
		tc.edit(&q)
		if _, err := SignStatementQuery(q, r.custodian.Public(), r.custodian.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: signed, or refused as %v; want %q", name, err, tc.want)
		}
	}
	// The longest custodian, the last place and the last server are asked
	// with and of.
	edge := r.query(custodianTwo)
	edge.Asker, edge.Server = Asker{Custodian: strings.Repeat("c", maxWordCustodian), Index: keyshare.MaxShares}, MaxFleetIndex
	if _, err := SignStatementQuery(edge, r.custodian.Public(), r.custodian.Sign); err != nil {
		t.Errorf("a question at the bounds: %v", err)
	}
	edge = r.query(serverThree)
	edge.Asker.Server, edge.Nonce = MaxFleetIndex, make([]byte, MaxStatementNonce)
	if _, err := SignStatementQuery(edge, r.asking.Public(), r.asking.Sign); err != nil {
		t.Errorf("a question of the last server, with the longest number: %v", err)
	}
	if _, err := SignStatementQuery(r.query(custodianTwo), r.custodian.Public(), nil); err == nil || !strings.Contains(err.Error(), "is signed under its asker's key") {
		t.Errorf("a question with nothing to sign it: %v", err)
	}
	failing := func([]byte) ([]byte, error) { return nil, errors.New("the key store is closed") }
	if _, err := SignStatementQuery(r.query(custodianTwo), r.custodian.Public(), failing); err == nil || !strings.Contains(err.Error(), "the key store is closed") {
		t.Errorf("a question whose signing failed: %v", err)
	}

	// What the server does not take.
	good, ofServer := r.signed(r.query(custodianTwo)), r.signed(r.query(serverThree))
	encoded := func(a Asker, edit func(*StatementQuery)) []byte {
		key := r.keyOf(a)
		q, err := SignStatementQuery(r.query(a), key.Public(), key.Sign)
		must(t, err)
		edit(&q)
		raw, err := EncodeStatementQuery(q)
		must(t, err)
		return raw
	}
	// A custodian's question under the key of a server of the fleet: the
	// name is the custodian's, the key is not.
	crossed := r.query(custodianTwo)
	crossed.SigningKey = SigningKeyDigest(r.asking.Public())
	crossed, err = SignStatementQuery(crossed, r.asking.Public(), r.asking.Sign)
	must(t, err)
	crossedRaw, err := EncodeStatementQuery(crossed)
	must(t, err)

	otherPolicy, otherDigest, otherServer, stranger, otherPlace, otherKey, noServers, strangerServer, otherServerKey, noCustodians :=
		r.asked, r.asked, r.asked, r.asked, r.asked, r.asked, r.asked, r.asked, r.asked, r.asked
	otherPolicy.PolicySerial = 8
	otherDigest.PolicySHA256 = strings.Repeat("ef", 32)
	otherServer.Server = 1
	stranger.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return crypto.SuitePublicKey{}, 0, false }
	otherPlace.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return r.custodian.Public(), 3, true }
	otherKey.Custodian = func(string) (crypto.SuitePublicKey, uint32, bool) { return other.Public(), 2, true }
	noCustodians.Custodian = nil
	noServers.FleetServer = nil
	strangerServer.FleetServer = func(uint32) (crypto.SuitePublicKey, bool) { return crypto.SuitePublicKey{}, false }
	otherServerKey.FleetServer = func(uint32) (crypto.SuitePublicKey, bool) { return other.Public(), true }
	for name, tc := range map[string]struct {
		raw   []byte
		check StatementQueryCheck
		want  string
	}{
		"too long":                           {make([]byte, MaxStatementBytes+1), r.asked, "at most"},
		"not a document":                     {[]byte("{"), r.asked, "decode"},
		"more after it":                      {append(append([]byte{}, good...), good...), r.asked, "trailing data"},
		"a field it has not":                 {bytes.Replace(good, []byte(`"server"`), []byte(`"sentinel": "x", "server"`), 1), r.asked, "decode"},
		"another schema":                     {encoded(custodianTwo, func(q *StatementQuery) { q.Schema = HoldingQuerySchema }), r.asked, "schema"},
		"another policy":                     {good, otherPolicy, "is under policy serial 7"},
		"another policy of the serial":       {good, otherDigest, "is under policy serial 7"},
		"to another server":                  {good, otherServer, "the question is to fleet server 2; this is fleet server 1"},
		"no custodian of it":                 {good, stranger, "is not one this server's policy names"},
		"a server that answers no custodian": {good, noCustodians, "is not one this server's policy names"},
		"another place":                      {good, otherPlace, "the policy gives that key the place 3"},
		"another signing key":                {good, otherKey, "signs under"},
		"a custodian's name, a server's key": {crossedRaw, r.asked, "signs under"},
		"no server of the fleet":             {ofServer, strangerServer, "fleet server 3 is not one this server's policy names"},
		"a server that answers no server":    {ofServer, noServers, "fleet server 3 is not one this server's policy names"},
		"a server under another key":         {ofServer, otherServerKey, "the policy's fleet server 3 signs under"},
		"changed after it":                   {encoded(custodianTwo, func(q *StatementQuery) { q.Nonce = bytes.Repeat([]byte{0x11}, tee.NonceMinBytes) }), r.asked, "signature does not verify"},
		"a server's, changed after it":       {encoded(serverThree, func(q *StatementQuery) { q.At = q.At.Add(time.Second) }), r.asked, "signature does not verify under the key of fleet server 3"},
		"not signed":                         {encoded(custodianTwo, func(q *StatementQuery) { q.Signature = nil }), r.asked, "signature does not verify"},
	} {
		if _, err := ParseStatementQuery(tc.raw, tc.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: taken, or refused as %v; want %q", name, err, tc.want)
		}
	}
	// A question as long as one may be is read, and refused for what it is.
	if _, err := ParseStatementQuery(make([]byte, MaxStatementBytes), r.asked); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Errorf("a question of the most bytes: %v", err)
	}
}

// A statement is the server's — its chip's and its sentinel key's —, to
// this asker and this question, or it is none.
func TestStatementRefusals(t *testing.T) {
	r := newStatementRig(t)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)

	// What a server's chip is not asked to quote.
	const one = "who asks a fleet server is one custodian"
	for name, tc := range map[string]struct {
		edit func(*Statement)
		want string
	}{
		"no policy":                        {func(s *Statement) { s.PolicySerial = 0 }, "names the policy it is under"},
		"a digest that is none":            {func(s *Statement) { s.PolicySHA256 = "" }, "names the policy it is under"},
		"no server":                        {func(s *Statement) { s.Server = 0 }, "an index is 1 to 255"},
		"a server past the last":           {func(s *Statement) { s.Server = MaxFleetIndex + 1 }, "an index is 1 to 255"},
		"no sentinel":                      {func(s *Statement) { s.Sentinel = "" }, "is not a sentinel key id"},
		"a short number":                   {func(s *Statement) { s.Nonce = nil }, "carries the question's number"},
		"a long number":                    {func(s *Statement) { s.Nonce = make([]byte, MaxStatementNonce+1) }, "carries the question's number"},
		"no time":                          {func(s *Statement) { s.At = time.Time{} }, "says when it was made"},
		"to nobody":                        {func(s *Statement) { s.Asker = Asker{} }, one},
		"to a custodian and a server":      {func(s *Statement) { s.Asker.Server = 3 }, one},
		"to itself":                        {func(s *Statement) { s.Asker = Asker{Server: 2} }, "a statement of fleet server 2 to itself"},
		"another generation's key":         {func(s *Statement) { s.Whole.KeyID = genomeKeyID(5) }, "as the key of generation 4"},
		"no bundle digest":                 {func(s *Statement) { s.Whole.BundleSHA256 = "4" }, "names generation 4 whole, with the digest of its bundle and when it was sealed"},
		"no time of sealing":               {func(s *Statement) { s.Whole.SealedAt = time.Time{} }, "names generation 4 whole, with the digest of its bundle and when it was sealed"},
		"a machine with no processor":      {func(s *Statement) { s.Machine.Processors = 0 }, "a fleet server's statement: machine: no processor"},
		"more memory free than there is":   {func(s *Statement) { s.Machine.MemoryFreeBytes = s.Machine.MemoryBytes + 1 }, "a fleet server's statement: machine:"},
		"an accelerator that is a display": {func(s *Statement) { s.Machine.Accelerators[0].Class = "030000" }, "its class is not an accelerator's"},
		// What it says of shares.
		"shares of what is no genome key": {func(s *Statement) { s.Assembling = []Assembling{{Turn: 3, KeyID: "kek-1", Custodians: []uint32{1}}} }, `names shares of "kek-1", which is no genome key`},
		"a key and no custodian":          {func(s *Statement) { s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4)}} }, "in turn 3 and no custodian whose share of it the server holds"},
		"custodians out of their order": {func(s *Statement) {
			s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{3, 1}}}
		}, "by their places, each once, in rising order"},
		"a custodian twice": {func(s *Statement) {
			s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{1, 1}}}
		}, "by their places, each once, in rising order"},
		"a custodian of no place": {func(s *Statement) {
			s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{0, 2}}}
		}, "by their places, each once, in rising order"},
		"a custodian past the last place": {func(s *Statement) {
			s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{2, MaxFleetIndex + 1}}}
		}, "by their places, each once, in rising order"},
		"a key's turn twice": {func(s *Statement) {
			s.Assembling = []Assembling{{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{1}}, {Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{2}}}
		}, "names the shares of " + genomeKeyID(4) + " in turn 3 twice"},
		"more keys and turns than a statement names": {func(s *Statement) {
			for turn := uint64(0); turn <= MaxAssembling; turn++ {
				s.Assembling = append(s.Assembling, Assembling{Turn: turn, KeyID: genomeKeyID(4), Custodians: []uint32{1}})
			}
		}, "names 33 keys and turns it holds shares of; at most 32"},
		"a share given up by custodian 0": {func(s *Statement) { s.GaveUp = []GaveUp{{Turn: 3, DecisionID: "decision-7"}} }, "as custodian 0's; a place is 1 to 255"},
		"a share given up by custodian 256": {func(s *Statement) {
			s.GaveUp = []GaveUp{{Custodian: MaxFleetIndex + 1, Turn: 3, DecisionID: "decision-7"}}
		}, "as custodian 256's; a place is 1 to 255"},
		"a share given up under no decision": {func(s *Statement) { s.GaveUp = []GaveUp{{Custodian: 2, Turn: 3}} }, "by the decision it was released under: an empty ID"},
		"a share given up twice": {func(s *Statement) {
			s.GaveUp = []GaveUp{{Custodian: 2, Turn: 3, DecisionID: "decision-7"}, {Custodian: 2, Turn: 3, DecisionID: "decision-7"}}
		}, "names the share of custodian 2 it gave up in turn 3 twice"},
		"more shares given up than a statement names": {func(s *Statement) {
			for turn := uint64(0); turn <= MaxGaveUp; turn++ {
				s.GaveUp = append(s.GaveUp, GaveUp{Custodian: 2, Turn: turn, DecisionID: "decision-7"})
			}
		}, "names 33 shares it gave up; at most 32"},
	} {
		s := r.statement(custodianTwo)
		tc.edit(&s)
		if _, err := AttestStatement(s, r.server, tee.ProviderSimulated); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: quoted, or refused as %v; want %q", name, err, tc.want)
		}
	}

	// The last server of a fleet says of itself, to the last custodian and
	// with the longest number.
	edge := r.statement(Asker{Custodian: strings.Repeat("c", maxWordCustodian), Index: keyshare.MaxShares})
	edge.Server, edge.Nonce = MaxFleetIndex, make([]byte, MaxStatementNonce)
	if _, err := AttestStatement(edge, r.server, tee.ProviderSimulated); err != nil {
		t.Errorf("a statement at the bounds: %v", err)
	}

	// What a sentinel's key does not sign: a statement with no report, and
	// one that names another sentinel.
	if _, err := SignStatement(r.statement(custodianTwo), r.sentinel); err == nil || !strings.Contains(err.Error(), "is signed over the report of its TEE") {
		t.Errorf("a statement with no report, signed: %v", err)
	}
	attested, err := AttestStatement(r.statement(custodianTwo), r.server, tee.ProviderSimulated)
	must(t, err)
	if _, err := SignStatement(attested, other); err == nil || !strings.Contains(err.Error(), "the key is") {
		t.Errorf("a statement signed under a key it does not name: %v", err)
	}
	if _, err := SignStatement(attested, nil); err == nil || !strings.Contains(err.Error(), "is signed under its sentinel's key: none was given") {
		t.Errorf("a statement signed under no key: %v", err)
	}

	// What the asker does not take.
	good := r.said(r.statement(custodianTwo))
	sent := func(s Statement) []byte {
		raw, err := EncodeStatement(s)
		must(t, err)
		return raw
	}
	// edited is the statement changed after its signature; resigned, the
	// statement changed after its report and signed again under the
	// sentinel's key: whoever holds the key and not the chip.
	edited := func(edit func(*Statement)) []byte {
		s := r.made(r.statement(custodianTwo))
		edit(&s)
		return sent(s)
	}
	resigned := func(edit func(*Statement)) []byte {
		s, err := AttestStatement(r.statement(custodianTwo), r.server, tee.ProviderSimulated)
		must(t, err)
		edit(&s)
		s.Alg = crypto.RecordAlg(r.sentinel.Suite())
		s.Signature, err = signatureOver(s, r.sentinel)
		must(t, err)
		return sent(s)
	}
	// Another machine of the server's image, under the sentinel's key: the
	// key without the chip.
	twin, err := tee.NewSimulated([]byte("fleet-server-v1"), bytes.Repeat([]byte{0x53}, 32))
	must(t, err)
	byTwin, err := AttestStatement(r.statement(custodianTwo), twin, tee.ProviderSimulated)
	must(t, err)
	byTwin, err = SignStatement(byTwin, r.sentinel)
	must(t, err)
	// The chip without the key: the server's report, under another key
	// that the statement names as its sentinel's.
	usurped := r.statement(custodianTwo)
	usurped.Sentinel = KeyID(other.Public())
	usurped, err = AttestStatement(usurped, r.server, tee.ProviderSimulated)
	must(t, err)
	usurped, err = SignStatement(usurped, other)
	must(t, err)

	otherPolicy, otherDigest, otherServer, otherAsker, aServer, otherNumber, otherSentinel, noVerifier :=
		r.answer, r.answer, r.answer, r.answer, r.answer, r.answer, r.answer, r.answer
	otherPolicy.PolicySerial = 8
	otherDigest.PolicySHA256 = strings.Repeat("ef", 32)
	otherServer.Server = 3
	otherAsker.Asker = Asker{Custodian: "custodian-1", Index: 1}
	aServer.Asker = serverThree
	otherNumber.Nonce = bytes.Repeat([]byte{0x11}, tee.NonceMinBytes)
	otherSentinel.SentinelKey = other.Public()
	noVerifier.Verifier = nil
	for name, tc := range map[string]struct {
		raw   []byte
		check StatementCheck
		want  string
	}{
		"too long":                               {make([]byte, MaxStatementBytes+1), r.answer, "at most"},
		"not a document":                         {[]byte("{"), r.answer, "decode"},
		"more after it":                          {append(append([]byte{}, good...), good...), r.answer, "trailing data"},
		"a field it has not":                     {bytes.Replace(good, []byte(`"server"`), []byte(`"leader": true, "server"`), 1), r.answer, "decode"},
		"another schema":                         {edited(func(s *Statement) { s.Schema = HoldingSchema }), r.answer, "schema"},
		"a report of no kind":                    {edited(func(s *Statement) { s.Attestation.Kind = "abacus" }), r.answer, "attestation kind"},
		"another policy":                         {good, otherPolicy, "is under policy serial 7"},
		"another policy of the serial":           {good, otherDigest, "is under policy serial 7"},
		"of another server":                      {good, otherServer, "the statement is fleet server 2's; fleet server 3 was asked"},
		"to another custodian":                   {good, otherAsker, `custodian 1 ("custodian-1") asked`},
		"to a custodian, a server asked":         {good, aServer, "fleet server 3 asked"},
		"to another question":                    {good, otherNumber, "does not carry this question's number"},
		"under another sentinel's key":           {good, otherSentinel, "the pinned sentinel is"},
		"the chip without the key":               {sent(usurped), r.answer, "the pinned sentinel is"},
		"not signed":                             {edited(func(s *Statement) { s.Signature = nil }), r.answer, "signature does not verify"},
		"changed after the signature":            {edited(func(s *Statement) { *s.Turn = 4 }), r.answer, "signature does not verify"},
		"its report changed after":               {edited(func(s *Statement) { s.Attestation.Evidence = append([]byte{0}, s.Attestation.Evidence...) }), r.answer, "signature does not verify"},
		"a suite it was not signed under":        {edited(func(s *Statement) { s.Alg = crypto.SuiteMLDSA87 }), r.answer, "signature does not verify"},
		"the key without the chip":               {sent(byTwin), r.answer, "attestation does not verify"},
		"changed after the report":               {resigned(func(s *Statement) { s.Whole.Generation, s.Whole.KeyID = 5, genomeKeyID(5) }), r.answer, "attestation does not verify"},
		"its machine changed after the report":   {resigned(func(s *Statement) { s.Machine.Processors = 64 }), r.answer, "attestation does not verify"},
		"its turn changed after the report":      {resigned(func(s *Statement) { s.Turn = nil }), r.answer, "attestation does not verify"},
		"its stop list changed after the report": {resigned(func(s *Statement) { *s.StopSerial = 1 }), r.answer, "attestation does not verify"},
		"no report":                              {resigned(func(s *Statement) { s.Attestation = nil }), r.answer, ErrUnattested.Error()},
		"nothing to verify it with":              {good, noVerifier, "no verifier"},
	} {
		if _, _, err := ParseStatement(tc.raw, tc.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: taken, or refused as %v; want %q", name, err, tc.want)
		}
	}
	// A statement as long as one may be is read, and refused for what it is.
	if _, _, err := ParseStatement(make([]byte, MaxStatementBytes), r.answer); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Errorf("a statement of the most bytes: %v", err)
	}
}

// A question and a statement name the suite they are signed under when it
// is not the first one (ADR 0031), and are held to it: here every key is
// on P-384. The report of the chip is over the statement before it names a
// suite, as a sentinel's records are.
func TestStatementUnderAnotherSuite(t *testing.T) {
	r := newStatementRigUnder(t, crypto.SuiteECDSAP384SHA384)
	for _, asker := range []Asker{custodianTwo, serverThree} {
		raw := r.signed(r.query(asker))
		q, err := ParseStatementQuery(raw, r.asked)
		must(t, err)
		if q.Alg != crypto.SuiteECDSAP384SHA384 || !bytes.Contains(raw, []byte(`"alg": "ecdsa-p384-sha384"`)) {
			t.Fatalf("the question of %s names the suite %q", asker, q.Alg)
		}
		stripped := q
		stripped.Alg = ""
		raw, err = EncodeStatementQuery(stripped)
		must(t, err)
		if _, err := ParseStatementQuery(raw, r.asked); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
			t.Fatalf("the question of %s with its suite taken out: %v", asker, err)
		}
	}
	made := r.made(r.statement(custodianTwo))
	raw, err := EncodeStatement(made)
	must(t, err)
	s, m, err := ParseStatement(raw, r.answer)
	must(t, err)
	if s.Alg != crypto.SuiteECDSAP384SHA384 || !bytes.Contains(raw, []byte(`"alg": "ecdsa-p384-sha384"`)) || !bytes.Equal(m, r.server.Measurement()) {
		t.Fatalf("the statement names the suite %q", s.Alg)
	}
	made.Alg = ""
	raw, err = EncodeStatement(made)
	must(t, err)
	if _, _, err := ParseStatement(raw, r.answer); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("the statement with its suite taken out: %v", err)
	}
}

// A server says what it is assembling — for each key and turn of the ring
// it holds a share of, the custodians whose shares those are, and whether
// the key was assembled from them — and what it gave up at a custodian's
// asking. A custodian's question may ask that custodian's own share to be
// given up, under the signature over the question; nobody else's may, and
// a question that asks nothing changes nothing.
func TestStatementSaysWhatItsServerAssemblesAndGaveUp(t *testing.T) {
	r := newStatementRig(t)
	s := r.statement(custodianTwo)
	s.Assembling = []Assembling{
		{Turn: 3, KeyID: genomeKeyID(4), Custodians: []uint32{1, 3}},
		{Turn: 2, KeyID: genomeKeyID(4), Custodians: []uint32{2}, Assembled: true},
		{Turn: 3, KeyID: genomeKeyID(3), Custodians: []uint32{MaxFleetIndex}},
	}
	s.GaveUp = []GaveUp{{Custodian: 2, Turn: 3, DecisionID: "decision-7"}, {Custodian: 2, Turn: 3, DecisionID: "decision-8"}, {Custodian: 1, Turn: 3, DecisionID: "decision-7"}}
	got, _, err := ParseStatement(r.said(s), r.answer)
	must(t, err)
	if !reflect.DeepEqual(got.Assembling, s.Assembling) || !reflect.DeepEqual(got.GaveUp, s.GaveUp) {
		t.Fatalf("what the server holds of shares, as it was read: %+v; what it gave up: %+v", got.Assembling, got.GaveUp)
	}
	// As many of each as a statement names.
	full := r.statement(custodianTwo)
	for turn := uint64(1); turn <= MaxAssembling; turn++ {
		full.Assembling = append(full.Assembling, Assembling{Turn: turn, KeyID: genomeKeyID(4), Custodians: []uint32{1}})
		full.GaveUp = append(full.GaveUp, GaveUp{Custodian: 2, Turn: turn, DecisionID: strings.Repeat("d", ids.MaxWireLen)})
	}
	if _, _, err := ParseStatement(r.said(full), r.answer); err != nil {
		t.Errorf("a statement of thirty-two keys and thirty-two shares given up: %v", err)
	}
	// A server that holds no share and gave none up says neither.
	if raw := r.said(r.statement(custodianTwo)); bytes.Contains(raw, []byte("assembling")) || bytes.Contains(raw, []byte("gave_up")) {
		t.Errorf("a statement of a server with no share says of shares:\n%s", raw)
	}

	// The custodian's question that asks its share to be given up.
	q := r.query(custodianTwo)
	q.GiveUp = &GiveUpAsk{Turn: 3, DecisionID: "decision-7"}
	asked, err := ParseStatementQuery(r.signed(q), r.asked)
	must(t, err)
	if asked.GiveUp == nil || *asked.GiveUp != (GiveUpAsk{Turn: 3, DecisionID: "decision-7"}) {
		t.Fatalf("the question as the server read it asks %+v to be given up", asked.GiveUp)
	}
	plain := r.signed(r.query(custodianTwo))
	if asked, err = ParseStatementQuery(plain, r.asked); err != nil || asked.GiveUp != nil || bytes.Contains(plain, []byte("give_up")) {
		t.Errorf("a question that asks nothing to be given up: %+v, %v", asked.GiveUp, err)
	}
	// What is asked to be given up is under the question's signature: put
	// into a question that was signed without it, or changed in one that
	// was signed with it, it is no question of the custodian's.
	var doc map[string]any
	must(t, json.Unmarshal(plain, &doc))
	doc["give_up"] = map[string]any{"turn": 3, "decision_id": "decision-7"}
	added, err := json.Marshal(doc)
	must(t, err)
	if _, err := ParseStatementQuery(added, r.asked); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Errorf("a question with a give-up put in after it was signed: %v", err)
	}
	must(t, json.Unmarshal(r.signed(q), &doc))
	doc["give_up"] = map[string]any{"turn": 4, "decision_id": "decision-7"}
	changed, err := json.Marshal(doc)
	must(t, err)
	if _, err := ParseStatementQuery(changed, r.asked); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Errorf("a question whose give-up names another turn than was signed: %v", err)
	}

	// What is not signed as such a question.
	for name, tc := range map[string]struct {
		asker Asker
		ask   GiveUpAsk
		want  string
	}{
		"a fleet server asks":       {serverThree, GiveUpAsk{Turn: 3, DecisionID: "decision-7"}, "at the asking of the custodian that released it, and of no one else"},
		"no decision":               {custodianTwo, GiveUpAsk{Turn: 3}, "names the decision it was released under: an empty ID"},
		"a decision of 257 bytes":   {custodianTwo, GiveUpAsk{Turn: 3, DecisionID: strings.Repeat("d", ids.MaxWireLen+1)}, "names the decision it was released under: an ID of 257 bytes"},
		"a decision with a newline": {custodianTwo, GiveUpAsk{Turn: 3, DecisionID: "decision\n7"}, "names the decision it was released under: an ID with a control character"},
	} {
		q := r.query(tc.asker)
		q.GiveUp = &tc.ask
		key := r.keyOf(tc.asker)
		if _, err := SignStatementQuery(q, key.Public(), key.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a question to give a share up, %s: %v; want %q", name, err, tc.want)
		}
	}
}

// A statement kept on a record of what was done on it is read again under
// its sentinel's key alone: the report it carries was verified when it was
// taken, and whoever reads the record holds the signature.
func TestStatementIsReadAgainFromARecord(t *testing.T) {
	r := newStatementRig(t)
	s := r.statement(custodianTwo)
	s.GaveUp = []GaveUp{{Custodian: 2, Turn: 3, DecisionID: "decision-7"}}
	raw := r.said(s)
	taken, _, err := ParseStatement(raw, r.answer)
	must(t, err)
	read, err := ReadStatement(raw, r.sentinel.Public(), 2)
	must(t, err)
	if !reflect.DeepEqual(read, taken) || len(read.GaveUp) != 1 || read.Attestation == nil {
		t.Fatalf("the statement read from a record: %+v; as it was taken: %+v", read, taken)
	}
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	var doc map[string]any
	must(t, json.Unmarshal(raw, &doc))
	doc["gave_up"] = []any{}
	changed, err := json.Marshal(doc)
	must(t, err)
	for name, tc := range map[string]struct {
		raw  []byte
		key  crypto.SuitePublicKey
		want string
	}{
		"under another sentinel's key": {raw, other.Public(), "the pinned sentinel is"},
		"changed since it was signed":  {changed, r.sentinel.Public(), "signature does not verify"},
		"what is no statement":         {[]byte("it gave the share up"), r.sentinel.Public(), "decode"},
		"with more after it":           {append(append([]byte(nil), raw...), []byte("{}")...), r.sentinel.Public(), "trailing data"},
		"too long":                     {append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), StatementBytesFor(2))...), r.sentinel.Public(), "at most"},
	} {
		if got, err := ReadStatement(tc.raw, tc.key, 2); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(got, Statement{}) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}
