// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package copies

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// heartbeatNaming is a heartbeat of the chain's sentinel in the chain's
// turn, signed under key, that names the lineage of those bytes — or none,
// when lineage is nil.
func heartbeatNaming(t *testing.T, key *crypto.SigningKey, ch Chain, lineage []byte) []byte {
	t.Helper()
	of := ch.Of.Under()
	custody := &sentinel.HeartbeatCustody{PolicySerial: of.PolicySerial, PolicySHA256: of.PolicySHA256, Turn: &of.Turn,
		Holders: []sentinel.Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "custodian-3"}}}
	if lineage != nil {
		sum := sha256.Sum256(lineage)
		custody.InForce, custody.LineageSHA256 = strings.Repeat("e", 64), hex.EncodeToString(sum[:])
	}
	now := time.Now().UTC()
	h, err := sentinel.SignHeartbeat(sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: 1, At: now, StartedAt: now,
		Status: sentinel.StatusWatching, Custody: custody, Nonce: bytes.Repeat([]byte{1}, sentinel.HeartbeatNonceBytes)}, key)
	must(t, err)
	raw, err := json.Marshal(h)
	must(t, err)
	return raw
}

// lineSays reports whether one of a report's lines says s.
func lineSays(lines []string, s string) bool {
	for _, l := range lines {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// Under the operator's next policy of a ring that goes round a chain is copied
// on where it was (ADR 0044, decision 2): the sentinel's word counts under the
// policy it speaks under until it is started under the next, and the lineage it
// names then is the one of its set under that policy, kept by that serial. What
// it said of a ring before this one, or under another policy of a serial, is
// not of the chain.
func TestPass_CopiesTheChainOnUnderTheNextPolicy(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	files := map[string][]byte{}
	way := &answers{answer: func(name string) (io.ReadCloser, error) {
		raw, ok := files[name]
		if !ok {
			return nil, kms.ErrCopyAbsent
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}}
	cfg, ch := holder(t, way)
	next := sentinel.PolicyName{Serial: 9, SHA256: strings.Repeat("9d", 32)}
	cfg.PolicySerial, cfg.PolicySHA256 = next.Serial, next.SHA256
	before := ch
	before.Key = theirs.Public()
	ch.Key, ch.Of.Policy = theirs.Public(), next
	cfg.Chains = func() []Chain { return []Chain{ch} }
	c, err := New(cfg)
	must(t, err)
	kept := func(name string) []byte {
		raw, _ := os.ReadFile(filepath.Join(ch.Dir, name))
		return raw
	}

	lineage := []byte(`{"lineage":"of the set under the policy before"}`)
	files[sentinel.HeartbeatFile], files[sentinel.LineageFile(7)] = heartbeatNaming(t, theirs, before, lineage), lineage
	if rep := c.Pass(context.Background()); !bytes.Equal(kept(sentinel.HeartbeatFile), files[sentinel.HeartbeatFile]) || !bytes.Equal(kept(sentinel.LineageFile(7)), lineage) {
		t.Fatalf("what the sentinel says under the policy before was not taken: %+v", rep)
	}
	under := []byte(`{"lineage":"of the set under the next policy"}`)
	files[sentinel.HeartbeatFile], files[sentinel.LineageFile(9)] = heartbeatNaming(t, theirs, ch, under), under
	if rep := c.Pass(context.Background()); !bytes.Equal(kept(sentinel.HeartbeatFile), files[sentinel.HeartbeatFile]) || !bytes.Equal(kept(sentinel.LineageFile(9)), under) {
		t.Fatalf("what the sentinel says under the next policy was not taken: %+v", rep)
	}
	held := kept(sentinel.HeartbeatFile)
	for name, of := range map[string]sentinel.PolicyName{
		"of a ring before this one":           {Serial: 6, SHA256: strings.Repeat("6d", 32)},
		"under another policy of this serial": {Serial: 9, SHA256: strings.Repeat("ee", 32)},
	} {
		other := ch
		other.Of.Began, other.Of.Policy = of, of
		files[sentinel.HeartbeatFile] = heartbeatNaming(t, theirs, other, nil)
		if rep := c.Pass(context.Background()); !bytes.Equal(kept(sentinel.HeartbeatFile), held) {
			t.Errorf("a heartbeat %s was taken: %+v", name, rep)
		}
	}
}

// A copier keeps a copy where its host says, and makes that place at its
// first pass over the chain, a directory of the holder's alone: the host
// of a fleet server and a custodian's name a directory for each chain, and
// nothing else makes it.
func TestPass_MakesThePlaceOfTheCopy(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	files := map[string][]byte{}
	way := &answers{answer: func(name string) (io.ReadCloser, error) {
		raw, ok := files[name]
		if !ok {
			return nil, kms.ErrCopyAbsent
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}}
	cfg, ch := holder(t, way)
	ch.Key, ch.Dir = theirs.Public(), filepath.Join(t.TempDir(), "copies", "a-chain")
	cfg.Chains = func() []Chain { return []Chain{ch} }
	c, err := New(cfg)
	must(t, err)
	files[sentinel.HeartbeatFile] = heartbeatNaming(t, theirs, ch, nil)
	rep := c.Pass(context.Background())
	held, err := os.ReadFile(filepath.Join(ch.Dir, sentinel.HeartbeatFile))
	if err != nil || !bytes.Equal(held, files[sentinel.HeartbeatFile]) || !lineSays(rep.Taken, sentinel.HeartbeatFile) || len(rep.Refused) != 0 {
		t.Fatalf("a copy whose place was not made before: %v; %+v", err, rep)
	}
	if info, err := os.Stat(ch.Dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("the place of the copy: %v, %v", info, err)
	}
	// A place that cannot be made: nothing of the chain is asked, and the
	// pass says why.
	blocked := ch
	blocked.Dir = filepath.Join(ch.Dir, sentinel.HeartbeatFile, "under-a-file")
	cfg.Chains = func() []Chain { return []Chain{blocked} }
	c, err = New(cfg)
	must(t, err)
	before := len(way.questions())
	if rep := c.Pass(context.Background()); len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], "the place the copy is kept in") || len(way.questions()) != before {
		t.Fatalf("a copy whose place cannot be made: %+v, asked %v", rep, way.questions()[before:])
	}
}

// The copies carry the lineage of the set of custodians the chain's
// sentinel deals to (ADR 0044, decisions 7 and 9): the one its newest
// heartbeat names by its digest is taken from the first source that gives
// it; other bytes under its name are not kept, and are said; a lineage the
// copy holds already is not asked again; and of a heartbeat that names
// none, none is asked.
func TestPass_TakesTheLineageTheHeartbeatNames(t *testing.T) {
	theirs, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	lineage := []byte(`{"lineage":"of the set the sentinel deals to"}`)
	files := map[string][]byte{}
	way := &answers{answer: func(name string) (io.ReadCloser, error) {
		raw, ok := files[name]
		if !ok {
			return nil, kms.ErrCopyAbsent
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}}
	cfg, ch := holder(t, way)
	ch.Key = theirs.Public()
	chains := []Chain{ch}
	cfg.Chains = func() []Chain { return chains }
	c, err := New(cfg)
	must(t, err)
	name := sentinel.LineageFile(7)
	kept := func(dir string) []byte {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		return raw
	}
	asked := func(from int) bool {
		for _, q := range way.questions()[from:] {
			if strings.HasSuffix(q, " "+name) {
				return true
			}
		}
		return false
	}

	// Other bytes under the lineage's name: not kept, and said.
	files[sentinel.HeartbeatFile] = heartbeatNaming(t, theirs, ch, lineage)
	files[name] = []byte(`{"lineage":"another"}`)
	rep := c.Pass(context.Background())
	if kept(ch.Dir) != nil || !lineSays(rep.Refused, "not the lineage the sentinel's heartbeat names") {
		t.Fatalf("other bytes under the lineage's name: %q kept; %+v", kept(ch.Dir), rep)
	}
	// The lineage the heartbeat names: taken.
	files[name] = lineage
	rep = c.Pass(context.Background())
	if !bytes.Equal(kept(ch.Dir), lineage) || !lineSays(rep.Taken, name) {
		t.Fatalf("the lineage the heartbeat names: %q kept; %+v", kept(ch.Dir), rep)
	}
	// Held already: not asked again.
	before := len(way.questions())
	c.Pass(context.Background())
	if asked(before) {
		t.Fatalf("a lineage the copy holds was asked again: %v", way.questions()[before:])
	}

	// A heartbeat that names no lineage: none is asked.
	other := ch
	other.Dir = t.TempDir()
	chains = []Chain{other}
	files[sentinel.HeartbeatFile] = heartbeatNaming(t, theirs, other, nil)
	before = len(way.questions())
	c.Pass(context.Background())
	if asked(before) || kept(other.Dir) != nil {
		t.Fatalf("of a heartbeat that names no lineage, one was asked: %v", way.questions()[before:])
	}
}
