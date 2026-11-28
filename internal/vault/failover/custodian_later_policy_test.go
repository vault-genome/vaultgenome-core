// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A record the sentinel dealt under a policy after the custodian's own —
// the operator's next policy reaches the custodians one after another, and
// the sentinel may hold it first — is held to the custodian's policy in
// what that policy knows of it: the custodian's own place. The next policy
// put another machine in place three; custodian one, under the policy
// before it, finds its own share dealt to a key of its own, and gives it.
// It does not refuse the generation for a place its policy does not know:
// enough custodians refusing so would have the standby step back from a
// generation they hold, to the last one dealt under the policy before.
// Its own place dealt to another key, or no place of its own in the record,
// it refuses, as its word, under the later policy's name: no word at all
// would leave the standby nothing to step back by. A record of its own
// policy is held to every place, as it always was.
func TestCustodians_ARecordOfALaterPolicyIsHeldToTheCustodiansOwnPlace(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	ks := q.keepers(shared_time.NewSystemClock())
	tend(t, ks...)
	results := q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	_ = results
	doc := mustShares(t, q.outbox, gen1)
	edited := func(serial uint64, edit func(*sentinel.Custody)) sentinel.SealRecord {
		rec := gen1
		c := *gen1.Custody
		c.Custodians = slices.Clone(c.Custodians)
		c.PolicySerial = serial
		edit(&c)
		rec.Custody = &c
		return rec
	}
	later := q.pol.Serial + 1
	elsewhere := func(c *sentinel.Custody) {
		c.Custodians[2].EscrowKey = "another key"
		c.Custodians[2].Custodian = "custodian-3-next"
	}
	one, err := q.executor(1)
	must(t, err)
	own, err := one.shares(gen1, doc)
	must(t, err)
	got, err := one.shares(edited(later, elsewhere), doc)
	if err != nil || len(got) != 1 || len(own) != 1 || !bytes.Equal(got[0].Plaintext, own[0].Plaintext) {
		t.Fatalf("a record of the next policy, another machine in place 3, to custodian one under the policy before: %d shares, %v", len(got), err)
	}
	for _, m := range append(own, got...) {
		clear(m.Plaintext)
	}

	refused := func(who *Executor, rec sentinel.SealRecord, says ...string) {
		t.Helper()
		var (
			out []kms.KeyMaterial
			err error
		)
		func() {
			// A record it cannot read past the end of is refused; the check
			// does not run past it.
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("the check ran past the record: %v", r)
				}
			}()
			out, err = who.shares(rec, doc)
		}()
		for _, m := range out {
			clear(m.Plaintext)
		}
		if err == nil || !errors.As(err, new(found)) {
			t.Fatalf("%d shares, %v: refused, as the custodian's word, was to be", len(out), err)
		}
		for _, s := range says {
			if !strings.Contains(err.Error(), s) {
				t.Fatalf("the refusal says %q; %q was to be in it", err, s)
			}
		}
	}
	under := fmt.Sprintf("dealt under policy serial %d, after this custodian's %d", later, q.pol.Serial)
	// Its own place dealt to another key; another share standing in it.
	refused(one, edited(later, func(c *sentinel.Custody) { c.Custodians[0].EscrowKey = "another key" }), under, "share 1 is encapsulated to the key another key")
	refused(one, edited(later, func(c *sentinel.Custody) { c.Custodians[0].Index, c.Custodians[1].Index = 2, 1 }), under, "share 2 stands in the place of the policy's custodian 1")
	// No place of its own: the next policy has two.
	three, err := q.executor(3)
	must(t, err)
	refused(three, edited(later, func(c *sentinel.Custody) { c.Custodians = c.Custodians[:2] }), under, "it deals no share in place 3")
	// A record of its own policy, another machine in place 3.
	refused(one, edited(q.pol.Serial, elsewhere), "share 3 is encapsulated to the key another key")
}
