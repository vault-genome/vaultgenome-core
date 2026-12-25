// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// copyQuery is an asker's question to fleet server 2 for a file of the
// chain its sentinel sealed in turn 3, not yet signed.
func (r *statementRig) copyQuery(a Asker, name string) CopyQuery {
	return CopyQuery{
		Server: KeyID(r.sentinel.Public()), SigningKey: SigningKeyDigest(r.keyOf(a).Public()),
		Sentinel: KeyID(r.sentinel.Public()), Turn: 3, Name: name, At: time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC),
	}
}

// copies is what fleet server 2 holds a question for a file to: custodian 2
// and fleet server 3 may ask it, each under its key.
func (r *statementRig) copies() CopyQueryCheck {
	return CopyQueryCheck{Server: KeyID(r.sentinel.Public()), Asker: func(signingKey string) (crypto.SuitePublicKey, Asker, bool) {
		for _, a := range []Asker{custodianTwo, serverThree} {
			if key := r.keyOf(a).Public(); SigningKeyDigest(key) == signingKey {
				return key, a, true
			}
		}
		return crypto.SuitePublicKey{}, Asker{}, false
	}}
}

// forged is a question signed as it stands, whatever its form: what the
// asker's own code would not make.
func (r *statementRig) forged(q CopyQuery, key *crypto.SigningKey) []byte {
	r.t.Helper()
	q.Schema, q.Alg = CopyQuerySchema, crypto.RecordAlg(key.Public().Suite)
	msg, err := crypto.CanonicalJSON(q.unsigned())
	must(r.t, err)
	q.Signature, err = key.Sign(msg)
	must(r.t, err)
	raw, err := EncodeCopyQuery(q)
	must(r.t, err)
	return raw
}

// A fleet server gives a file of a copy it holds to those the policy
// names, and to no one else (ADR 0044, decision 7): the question names the
// chain, the file and the byte to begin at, under the key the policy names
// for who asks — a custodian's signing key, a fleet server's sentinel key.
// Whose key it is the server's policy says, and nothing in the question.
func TestCopyQuery_IsOfOneThePolicyNames(t *testing.T) {
	r := newStatementRig(t)
	for name, tc := range map[string]struct {
		asker Asker
		file  string
		from  int64
	}{
		"a custodian for a record":           {custodianTwo, RecordName(4), 0},
		"a custodian for shares":             {custodianTwo, SharesName(4), 0},
		"a custodian for the heartbeat":      {custodianTwo, HeartbeatFile, 0},
		"a fleet server for a record":        {serverThree, RecordName(4), 0},
		"a fleet server for a bundle":        {serverThree, BundleName(4), 0},
		"a fleet server for a bundle's rest": {serverThree, BundleName(4), 1 << 20},
	} {
		q, key := r.copyQuery(tc.asker, tc.file), r.keyOf(tc.asker)
		q.From = tc.from
		signed, err := SignCopyQuery(q, key.Public(), key.Sign)
		must(t, err)
		raw, err := EncodeCopyQuery(signed)
		must(t, err)
		got, who, err := ParseCopyQuery(raw, r.copies())
		if err != nil || who != tc.asker || !reflect.DeepEqual(got, signed) || got.Schema != CopyQuerySchema || len(got.Signature) == 0 {
			t.Errorf("%s: %+v of %s, %v", name, got, who, err)
		}
		if len(raw) > MaxCopyQueryBytes {
			t.Errorf("%s is %d bytes; a question is at most %d", name, len(raw), MaxCopyQueryBytes)
		}
	}
	// Under another suite of signatures the question says which, and is
	// held to it (ADR 0031).
	for _, suite := range []crypto.SignatureSuite{crypto.SuiteECDSAP384SHA384, crypto.SuiteMLDSA87} {
		if suite.Available() != nil {
			continue // not in the cryptographic module of this build
		}
		other := newStatementRigUnder(t, suite)
		q := other.copyQuery(serverThree, BundleName(4))
		signed, err := SignCopyQuery(q, other.asking.Public(), other.asking.Sign)
		must(t, err)
		raw, err := EncodeCopyQuery(signed)
		must(t, err)
		if got, _, err := ParseCopyQuery(raw, other.copies()); err != nil || got.Alg != suite || !reflect.DeepEqual(got, signed) {
			t.Errorf("a question signed under %s: alg %q, %v", suite, got.Alg, err)
		}
		if len(raw) > MaxCopyQueryBytes {
			t.Errorf("a question signed under %s is %d bytes; a question is at most %d", suite, len(raw), MaxCopyQueryBytes)
		}
	}
	// It is signed under the key it names, and under no other.
	q := r.copyQuery(custodianTwo, RecordName(4))
	if _, err := SignCopyQuery(q, r.asking.Public(), r.asking.Sign); err == nil || !strings.Contains(err.Error(), "the question names the signing key") {
		t.Errorf("a question signed under another key than it names: %v", err)
	}
	if _, err := SignCopyQuery(q, r.custodian.Public(), nil); err == nil || !strings.Contains(err.Error(), "is signed under its asker's key") {
		t.Errorf("a question signed by nothing: %v", err)
	}
}

// What is no question for a file: by its form, which its asker's own code
// holds it to before it signs, and the server again as it reads it.
func TestCopyQuery_Form(t *testing.T) {
	r := newStatementRig(t)
	for name, tc := range map[string]struct {
		asker  Asker
		file   string
		change func(*CopyQuery)
		want   string
	}{
		"to no server":                 {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Server = "" }, "names the server asked by its sentinel"},
		"to a server by its number":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Server = "2" }, "names the server asked by its sentinel"},
		"that names no signing key":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.SigningKey = "" }, "names the key it is signed under"},
		"of a chain of no sentinel":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Sentinel = "" }, "names the chain's sentinel"},
		"of a chain of what is none":   {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Sentinel = "fleet-server-2" }, "names the chain's sentinel"},
		"for no file":                  {custodianTwo, "", nil, "is not a file of an outbox that one holder gives another"},
		"for a file by a path":         {custodianTwo, "../" + RecordName(4), nil, "is not a file of an outbox that one holder gives another"},
		"for the arming":               {custodianTwo, "arming.json", nil, "is not a file of an outbox that one holder gives another"},
		"for an escrow envelope":       {serverThree, EscrowName(4), nil, "is not a file of an outbox that one holder gives another"},
		"from before the first byte":   {serverThree, BundleName(4), func(q *CopyQuery) { q.From = -1 }, "a bundle is asked for from the byte its taking stopped at"},
		"for a record from its middle": {serverThree, RecordName(4), func(q *CopyQuery) { q.From = 10 }, "every other file is asked for whole"},
		"for shares from their middle": {custodianTwo, SharesName(4), func(q *CopyQuery) { q.From = 1 }, "every other file is asked for whole"},
		"asked at no time":             {custodianTwo, RecordName(4), func(q *CopyQuery) { q.At = time.Time{} }, "says when it was asked"},
	} {
		q := r.copyQuery(tc.asker, tc.file)
		if tc.change != nil {
			tc.change(&q)
		}
		key := r.keyOf(tc.asker)
		if _, err := SignCopyQuery(q, key.Public(), key.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("signing a question %s: %v; want %q", name, err, tc.want)
		}
		if _, _, err := ParseCopyQuery(r.forged(q, key), r.copies()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a question %s, signed as it stands: %v; want %q", name, err, tc.want)
		}
	}
}

// What a fleet server does not answer: a question to another server, one
// under a key its policy does not name, its own among those, one signed by
// another than the key it names, one changed since it was signed, a
// custodian's for a bundle — and what is no question at all.
func TestCopyQuery_Refusals(t *testing.T) {
	r := newStatementRig(t)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	signedBy := func(q CopyQuery, key *crypto.SigningKey) []byte {
		q.SigningKey = SigningKeyDigest(key.Public())
		return r.forged(q, key)
	}
	good := r.forged(r.copyQuery(custodianTwo, RecordName(4)), r.custodian)
	if _, _, err := ParseCopyQuery(good, r.copies()); err != nil {
		t.Fatalf("the question as it is: %v", err)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"to another server": {func() []byte {
			q := r.copyQuery(custodianTwo, RecordName(4))
			q.Server = KeyID(r.asking.Public())
			return r.forged(q, r.custodian)
		}(), "the question is to the server of " + KeyID(r.asking.Public()) + "; this is the server of " + KeyID(r.sentinel.Public())},
		"under a stranger's key":           {signedBy(r.copyQuery(custodianTwo, RecordName(4)), stranger), "is of none this server's policy names"},
		"under the asked server's own key": {signedBy(r.copyQuery(serverThree, RecordName(4)), r.sentinel), "is of none this server's policy names"},
		"of a custodian for a bundle":      {r.forged(r.copyQuery(custodianTwo, BundleName(4)), r.custodian), "a custodian takes records and shares, and no bundle"},
		"of a custodian for a bundle's rest": {func() []byte {
			q := r.copyQuery(custodianTwo, BundleName(4))
			q.From = 5
			return r.forged(q, r.custodian)
		}(), "a custodian takes records and shares, and no bundle"},
		"signed by a stranger under the policy's name": {func() []byte {
			return r.forged(r.copyQuery(custodianTwo, RecordName(4)), stranger)
		}(), "the question's signature does not verify under the key of custodian 2"},
		"for another file than was signed": {bytes.Replace(good, []byte(RecordName(4)), []byte(RecordName(5)), 1), "the question's signature does not verify"},
		"of another chain than was signed": {bytes.Replace(good, []byte(`"turn": 3`), []byte(`"turn": 2`), 1), "the question's signature does not verify"},
		"of another schema":                {bytes.Replace(good, []byte(CopyQuerySchema), []byte("vault-genome/fleet-copy-query/v2"), 1), `schema "vault-genome/fleet-copy-query/v2", want "vault-genome/fleet-copy-query/v1"`},
		"with more after it":               {append(append([]byte(nil), good...), []byte("{}")...), "trailing data"},
		"with a field it has not":          {bytes.Replace(good, []byte(`"turn": 3`), []byte(`"turn": 3, "all": true`), 1), "unknown field"},
		"that is no document":              {[]byte("give me the bundle"), "decode"},
		"longer than a question is":        {append(append([]byte(nil), good...), bytes.Repeat([]byte(" "), MaxCopyQueryBytes)...), "at most 16384"},
	} {
		if got, who, err := ParseCopyQuery(tc.raw, r.copies()); err == nil || !strings.Contains(err.Error(), tc.want) || who != (Asker{}) || !reflect.DeepEqual(got, CopyQuery{}) {
			t.Errorf("a question %s: %v; want %q", name, err, tc.want)
		}
	}
	if !bytes.Contains(good, []byte(`"turn": 3`)) {
		t.Fatalf("the question as it is sent names its turn otherwise than this test changes it:\n%s", good)
	}
}
