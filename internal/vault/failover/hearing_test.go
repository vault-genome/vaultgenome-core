// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// What a policy has a custodian hear the others with: the policy itself,
// its threshold, how long a silent custodian goes before it is held lost,
// and the set as the policy names it. What is the custodian's own is left
// to its host.
func TestPolicyGivesACustodianItsHearing(t *testing.T) {
	sentinelKey, _ := operatorKey(t)
	_, key := operatorKey(t)
	unsigned := v3Policy(t, sentinelKey)
	unsigned.Custody.LostSeconds = 90
	p, err := Sign(unsigned, key)
	must(t, err)
	verifiers, err := p.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	me := p.Custody.Custodians[1]
	cfg, err := p.Hearing(p.Custody.Custodians, me, verifiers)
	must(t, err)
	if cfg.PolicySerial != p.Serial || cfg.PolicySHA256 != hex.EncodeToString(p.Digest()) || cfg.Threshold != 2 || cfg.LostAfter != 90*time.Second ||
		cfg.Me != 2 || !bytes.Equal(cfg.Key.Bytes, me.SigningPublicKey) || cfg.Key.Suite != me.SigningKey().Suite || len(cfg.Members) != 3 {
		t.Fatalf("hearing %+v", cfg)
	}
	for i, m := range p.Custody.Custodians {
		got := cfg.Members[i]
		if got.Place != m.Index || got.ID != m.SigningKeyID || !bytes.Equal(got.Key.Bytes, m.SigningPublicKey) || got.Endpoint != m.Endpoint ||
			got.Verifier == nil || len(got.Measurements) != len(m.Measurements) || got.Measurements[0] != m.Measurements[0] {
			t.Fatalf("custodian %d: %+v", i+1, got)
		}
	}
	if cfg.Sign != nil || cfg.Chip != nil || cfg.ChipKind != "" || cfg.Ask != nil || cfg.Clock != nil || cfg.Journal != nil || cfg.Acts != nil ||
		cfg.Every != 0 || cfg.Timeout != 0 || cfg.AnswerEvery != 0 {
		t.Fatalf("what is the custodian's own, and the pace, are not the policy's to give: %+v", cfg)
	}

	// A policy that does not say: five minutes.
	silent, err := Sign(v3Policy(t, sentinelKey), key)
	must(t, err)
	cfg, err = silent.Hearing(silent.Custody.Custodians, silent.Custody.Custodians[0], verifiers)
	must(t, err)
	if cfg.LostAfter != DefaultLostAfter || cfg.Me != 1 {
		t.Fatalf("a policy that does not say: lost after %s, as custodian %d", cfg.LostAfter, cfg.Me)
	}

	// What cannot be built.
	if _, err := p.Hearing(p.Custody.Custodians, me, CustodianVerifiers{1: verifiers[1], 2: verifiers[2]}); err == nil || !strings.Contains(err.Error(), "no verifier for the TEE of custodian 3") {
		t.Fatalf("a custodian without a verifier: %v", err)
	}
	one := p
	one.Custody = nil
	if _, err := one.Hearing(nil, me, verifiers); err == nil || !strings.Contains(err.Error(), "names no custodians") {
		t.Fatalf("a policy of one authority: %v", err)
	}
}
