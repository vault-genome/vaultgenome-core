// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// Under a policy whose set of custodians changes, the sentinel of a turn
// that goes on from a restore deals to the set this server held at that
// move (ADR 0044, decision 9): before it is made, the lineage kept beside
// the chain the move restored is put in its outbox, held to the policy. An
// outbox that keeps a lineage keeps its own; nothing kept beside the chain
// puts nothing there, nor does a policy whose set does not change; and on a
// lineage that does not hold to the policy no sentinel is made.
func TestHand_TheTurnDealsToTheSetTheServerHeldAtTheMove(t *testing.T) {
	known := lineages{"lineage-r1": {Custodians: map[ids.KeyID]uint32{"reserve-1": 1, "custodian-2": 2, "custodian-3": 3}, Redealings: []string{"r1"}}}
	// Fleet server 2 restored, in turn 0, a generation of fleet server 3's
	// chain, and goes on in turn 1; beside that chain is kept what beside
	// says.
	restoredAt := func(setOf func([]byte) (crosscloud.InForce, error), beside []byte) (Config, *sentinels) {
		t.Helper()
		c, made, _ := withHand(t, &shown{primary: 1}, 1)
		c.SetOf = setOf
		state := t.TempDir()
		must(t, os.WriteFile(filepath.Join(state, "adapter.bin"), []byte("the genome of turn 0"), 0o600))
		three, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		must(t, err)
		bundlePath := sealIn(t, state, c.ChainDir(3, 0), three)
		restoredHere(t, c, 0, "genome-key-1", state, bundlePath)
		if beside != nil {
			must(t, sentinel.WriteLineage(c.ChainDir(3, 0), c.PolicySerial, beside))
		}
		return c, made
	}
	tend := func(c Config) error {
		t.Helper()
		s, err := New(c)
		must(t, err)
		t.Cleanup(s.Close)
		return s.tend()
	}
	inOutbox := func(c Config) []byte {
		t.Helper()
		raw, err := sentinel.ReadLineage(c.ChainDir(2, 1), c.PolicySerial)
		must(t, err)
		return raw
	}

	// The lineage kept beside the chain is in the outbox when the sentinel
	// is made.
	c, made := restoredAt(known.setOf, []byte("lineage-r1"))
	var atMaking []byte
	c.Hand.Sentinel = func(turn uint64, outbox string, parent *bundle.Identity) (HandSentinel, error) {
		raw, err := sentinel.ReadLineage(outbox, c.PolicySerial)
		must(t, err)
		atMaking = raw
		return made.make(turn, outbox, parent)
	}
	must(t, tend(c))
	if string(atMaking) != "lineage-r1" || len(made.all()) != 1 || made.all()[0].turn != 1 {
		t.Fatalf("the lineage in the outbox of turn 1 when its sentinel was made: %q; the sentinels made: %d", atMaking, len(made.all()))
	}

	// An outbox that keeps a lineage keeps its own.
	c, made = restoredAt(known.setOf, []byte("lineage-r1"))
	must(t, os.MkdirAll(c.ChainDir(2, 1), 0o700))
	must(t, sentinel.WriteLineage(c.ChainDir(2, 1), c.PolicySerial, []byte("its own")))
	must(t, tend(c))
	if got := inOutbox(c); string(got) != "its own" || len(made.all()) != 1 {
		t.Fatalf("an outbox with a lineage of its own keeps %q; the sentinels made: %d", got, len(made.all()))
	}

	// Nothing kept beside the chain, and a policy whose set does not change:
	// nothing is put in the outbox, and the sentinel is made.
	for name, tc := range map[string]struct {
		setOf  func([]byte) (crosscloud.InForce, error)
		beside []byte
	}{
		"nothing kept beside the chain": {known.setOf, nil},
		"a set that does not change":    {nil, []byte("lineage-r1")},
	} {
		c, made := restoredAt(tc.setOf, tc.beside)
		must(t, tend(c))
		if got := inOutbox(c); got != nil || len(made.all()) != 1 {
			t.Errorf("%s: the outbox keeps %q; the sentinels made: %d", name, got, len(made.all()))
		}
	}

	// A lineage that does not hold to the policy: no sentinel is made on it.
	c, made = restoredAt(known.setOf, []byte("a lineage the policy does not hold"))
	if err := tend(c); err == nil || !strings.Contains(err.Error(), "does not hold to the policy, and the sentinel of the turn is not made on it") {
		t.Fatalf("a lineage that does not hold: %v", err)
	}
	if got := inOutbox(c); got != nil || len(made.all()) != 0 {
		t.Fatalf("on a lineage that does not hold, the outbox keeps %q; the sentinels made: %d", got, len(made.all()))
	}
}
