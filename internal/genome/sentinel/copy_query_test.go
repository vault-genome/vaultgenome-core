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
		PolicySerial: r.asked.PolicySerial, PolicySHA256: r.asked.PolicySHA256, Server: 2,
		Asker: a, SigningKey: SigningKeyDigest(r.keyOf(a).Public()),
		Sentinel: KeyID(r.sentinel.Public()), Turn: 3, Name: name, At: time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC),
	}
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
func TestCopyQuery_IsOfOneThePolicyNames(t *testing.T) {
	r := newStatementRig(t)
	for name, q := range map[string]CopyQuery{
		"a custodian for a record":           r.copyQuery(custodianTwo, RecordName(4)),
		"a custodian for shares":             r.copyQuery(custodianTwo, SharesName(4)),
		"a custodian for the heartbeat":      r.copyQuery(custodianTwo, HeartbeatFile),
		"a fleet server for a record":        r.copyQuery(serverThree, RecordName(4)),
		"a fleet server for a bundle":        r.copyQuery(serverThree, BundleName(4)),
		"a fleet server for a bundle's rest": func() CopyQuery { q := r.copyQuery(serverThree, BundleName(4)); q.From = 1 << 20; return q }(),
	} {
		key := r.keyOf(q.Asker)
		signed, err := SignCopyQuery(q, key.Public(), key.Sign)
		must(t, err)
		raw, err := EncodeCopyQuery(signed)
		must(t, err)
		got, err := ParseCopyQuery(raw, r.asked)
		if err != nil || !reflect.DeepEqual(got, signed) || got.Schema != CopyQuerySchema || len(got.Signature) == 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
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
		if got, err := ParseCopyQuery(raw, other.asked); err != nil || got.Alg != suite || !reflect.DeepEqual(got, signed) {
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
		"under no policy":              {custodianTwo, RecordName(4), func(q *CopyQuery) { q.PolicySerial = 0 }, "names the policy it is under"},
		"under a policy of no digest":  {custodianTwo, RecordName(4), func(q *CopyQuery) { q.PolicySHA256 = "cd" }, "names the policy it is under"},
		"to no server":                 {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Server = 0 }, "a question to fleet server 0"},
		"to a server past the last":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Server = MaxFleetIndex + 1 }, "a question to fleet server 256"},
		"that names no signing key":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.SigningKey = "" }, "names the key it is signed under"},
		"of a chain of no sentinel":    {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Sentinel = "" }, "is not a sentinel key id"},
		"of a chain of what is none":   {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Sentinel = "fleet-server-2" }, "is not a sentinel key id"},
		"for no file":                  {custodianTwo, "", nil, "is not a file of an outbox that one holder gives another"},
		"for a file by a path":         {custodianTwo, "../" + RecordName(4), nil, "is not a file of an outbox that one holder gives another"},
		"for the arming":               {custodianTwo, "arming.json", nil, "is not a file of an outbox that one holder gives another"},
		"for an escrow envelope":       {serverThree, EscrowName(4), nil, "is not a file of an outbox that one holder gives another"},
		"from before the first byte":   {serverThree, BundleName(4), func(q *CopyQuery) { q.From = -1 }, "a bundle is asked for from the byte its taking stopped at"},
		"for a record from its middle": {serverThree, RecordName(4), func(q *CopyQuery) { q.From = 10 }, "every other file is asked for whole"},
		"for shares from their middle": {custodianTwo, SharesName(4), func(q *CopyQuery) { q.From = 1 }, "every other file is asked for whole"},
		"asked at no time":             {custodianTwo, RecordName(4), func(q *CopyQuery) { q.At = time.Time{} }, "says when it was asked"},
		"of no asker":                  {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Asker = Asker{} }, "who asks a fleet server is one custodian"},
		"of a custodian and a server":  {custodianTwo, RecordName(4), func(q *CopyQuery) { q.Asker.Server = 3 }, "who asks a fleet server is one custodian"},
		"of the server it is asked of": {serverThree, RecordName(4), func(q *CopyQuery) { q.Asker.Server = 2 }, "fleet server 2 is asked by itself"},
		"of a custodian for a bundle":  {custodianTwo, BundleName(4), nil, "a custodian takes records and shares, and no bundle"},
		"of a custodian for its rest":  {custodianTwo, BundleName(4), func(q *CopyQuery) { q.From = 5 }, "a custodian takes records and shares, and no bundle"},
	} {
		q := r.copyQuery(tc.asker, tc.file)
		if tc.change != nil {
			tc.change(&q)
		}
		key := r.keyOf(tc.asker)
		if _, err := SignCopyQuery(q, key.Public(), key.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("signing a question %s: %v; want %q", name, err, tc.want)
		}
		if _, err := ParseCopyQuery(r.forged(q, key), r.asked); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("a question %s, signed as it stands: %v; want %q", name, err, tc.want)
		}
	}
}

// What a fleet server does not answer: a question under another policy, to
// another server, of one the policy does not name or names otherwise,
// under another key than the policy's, changed since it was signed — and
// what is no question at all.
func TestCopyQuery_Refusals(t *testing.T) {
	r := newStatementRig(t)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	signedBy := func(q CopyQuery, key *crypto.SigningKey) []byte {
		q.SigningKey = SigningKeyDigest(key.Public())
		return r.forged(q, key)
	}
	good := r.forged(r.copyQuery(custodianTwo, RecordName(4)), r.custodian)
	if _, err := ParseCopyQuery(good, r.asked); err != nil {
		t.Fatalf("the question as it is: %v", err)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"under the serial after": {func() []byte {
			q := r.copyQuery(custodianTwo, RecordName(4))
			q.PolicySerial++
			return r.forged(q, r.custodian)
		}(),
			"the question is under policy serial 8"},
		"under another policy of the serial": {func() []byte {
			q := r.copyQuery(custodianTwo, RecordName(4))
			q.PolicySHA256 = strings.Repeat("ef", 32)
			return r.forged(q, r.custodian)
		}(), "this server stands under serial 7"},
		"to another server": {func() []byte {
			q := r.copyQuery(custodianTwo, RecordName(4))
			q.Server = 1
			return r.forged(q, r.custodian)
		}(),
			"the question is to fleet server 1; this is fleet server 2"},
		"of a custodian the policy does not name": {func() []byte {
			q := r.copyQuery(Asker{Custodian: "custodian-9", Index: 2}, RecordName(4))
			return r.forged(q, r.custodian)
		}(), `custodian 2 ("custodian-9") is not one this server's policy names`},
		"of a custodian in another place": {func() []byte {
			q := r.copyQuery(Asker{Custodian: "custodian-2", Index: 3}, RecordName(4))
			return r.forged(q, r.custodian)
		}(), "the policy gives that key the place 2"},
		"of a server the fleet has not": {func() []byte {
			q := r.copyQuery(Asker{Server: 4}, RecordName(4))
			return r.forged(q, r.asking)
		}(), "fleet server 4 is not one this server's policy names"},
		"of a custodian under a stranger's key": {signedBy(r.copyQuery(custodianTwo, RecordName(4)), stranger), "the question names the signing key"},
		"of a server under a custodian's key":   {signedBy(r.copyQuery(serverThree, BundleName(4)), r.custodian), "the question names the signing key"},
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
		if got, err := ParseCopyQuery(tc.raw, r.asked); err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(got, CopyQuery{}) {
			t.Errorf("a question %s: %v; want %q", name, err, tc.want)
		}
	}
	if !bytes.Contains(good, []byte(`"turn": 3`)) {
		t.Fatalf("the question as it is sent names its turn otherwise than this test changes it:\n%s", good)
	}
	// A server that names no custodians answers none, and one that names
	// no servers answers none of them.
	bare := r.asked
	bare.Custodian = nil
	if _, err := ParseCopyQuery(good, bare); err == nil || !strings.Contains(err.Error(), "is not one this server's policy names") {
		t.Errorf("a custodian's question to a server that names no custodians: %v", err)
	}
	bare = r.asked
	bare.FleetServer = nil
	if _, err := ParseCopyQuery(r.forged(r.copyQuery(serverThree, BundleName(4)), r.asking), bare); err == nil || !strings.Contains(err.Error(), "is not one this server's policy names") {
		t.Errorf("a server's question to a server that names no servers: %v", err)
	}
}
