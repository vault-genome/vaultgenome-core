// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A sentinel that deals to the set a lineage shows is started again while
// the lineage cannot be held to the policy a second time: no chip's maker
// answers, or a certificate has run out since the lineage was taken. It
// starts all the same, and deals to that set. The lineage is in its outbox,
// and its own last heartbeat, under its own signature, names it by its
// digest: the sentinel held it to the policy when it took it, and reads it
// now for the set it shows. Before this was built it did not start in its
// own outbox: its heartbeat stopped, and the custodians took the silence
// for the loss of the primary. A lineage in the outbox that its heartbeat
// does not name is held to the policy as one a custodian gives.
func TestStartedAgainTheSentinelDealsToTheSetOfTheLineageItTook(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
	r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{
		"one":                 r.in([]string{firstRedealing}, c1, c2, reserve),
		"one, in other bytes": r.in([]string{firstRedealing}, c1, c2, reserve),
		"two":                 r.in([]string{firstRedealing, secondRedealing}, c1, c2, reserve),
	}
	cfg, lineages := r.told(2, pubs[:3], sets)
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	if h := r.heartbeat().Custody; h.InForce != "" || h.LineageSHA256 != "" {
		t.Fatalf("a sentinel that deals to the policy's own set names a lineage in its heartbeat: %+v", h)
	}
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("the sentinel deals to %+v", set)
	}
	r.sealNext(s, "weights v3")
	// Its heartbeat names the lineage it deals by: the re-dealing it ends
	// with, and the bytes the outbox holds.
	kept := mustRead(t, filepath.Join(r.outbox, LineageFile(testPolicySerial)))
	if h := r.heartbeat().Custody; h.InForce != firstRedealing || h.LineageSHA256 != LineageDigest(kept) || string(kept) != "one" {
		t.Fatalf("the heartbeat names the lineage %q (%s); the outbox holds %q (%s)", h.InForce, h.LineageSHA256, kept, LineageDigest(kept))
	}

	// Started again while no chip's maker answers: a lineage cannot be held
	// to the policy.
	unanswered := func() Config {
		again := cfg
		custody := *cfg.Custody
		custody.SetOf = func([]byte) (InForce, error) {
			return InForce{}, fmt.Errorf("the acceptance of the member in place 3: %w", tee.ErrUnreachable)
		}
		again.Custody = &custody
		return again
	}
	r.book().words = map[string][]byte{}
	again, err := New(unanswered())
	if err != nil {
		t.Fatalf("the sentinel does not start again in its own outbox: %v", err)
	}
	if set := again.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("started again, the sentinel deals to %+v", set)
	}
	again.AskCustodians(context.Background())
	gen2 := r.sealNext(again, "weights v4")
	if gen2.Custody.InForce != firstRedealing || gen2.Custody.Custodians[2].Custodian != reserve.config().Custodian {
		t.Fatalf("started again, generation 2 is dealt to the set named %q, place 3 to %s", gen2.Custody.InForce, gen2.Custody.Custodians[2].Custodian)
	}
	if h := r.heartbeat().Custody; h.InForce != firstRedealing || h.LineageSHA256 != LineageDigest(kept) {
		t.Fatalf("started again, the heartbeat names the lineage %q (%s)", h.InForce, h.LineageSHA256)
	}

	// Another lineage in the outbox than the one the heartbeat names is held
	// to the policy as one a custodian gives: with no chip's maker answering
	// it does not hold, and the sentinel does not go by it. The sentinel
	// knows the lineage it held by its bytes: one of the same re-dealings in
	// other bytes is another, as a longer one put in its place is.
	for _, other := range []string{"one, in other bytes", "two"} {
		write(t, filepath.Join(r.outbox, LineageFile(testPolicySerial)), other)
		if _, err := New(unanswered()); err == nil || !strings.Contains(err.Error(), "does not hold") || !strings.Contains(err.Error(), "could not be reached") {
			t.Fatalf("the lineage %q, which the heartbeat does not name, with no chip's maker to hold it to: %v", other, err)
		}
	}
	// Held to the policy, it is taken as before.
	held, err := New(cfg)
	must(t, err)
	if by := held.custody.by(); by != secondRedealing {
		t.Fatalf("a lineage that holds: the sentinel deals to the set that came by %q", by)
	}
}
