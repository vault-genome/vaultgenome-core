// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"testing"
)

// The heartbeat names the operator's policy its sentinel deals under as
// the record of every generation does: by its serial and by its digest
// (ADR 0042, decision 9). Whoever reads the heartbeat holds it to a policy
// by the digest; the serial alone is the name of every policy the operator
// ever signed under that number.
func TestTheHeartbeatNamesThePolicyOfItsRecords(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	s, err := New(cfg)
	must(t, err)
	rec := r.sealNext(s, "weights v2")
	h := r.heartbeat().Custody
	if h == nil || h.PolicySerial != testPolicySerial || h.PolicySHA256 != testPolicySHA256 {
		t.Fatalf("the heartbeat names the policy %+v; the sentinel deals under serial %d, %s", h, testPolicySerial, testPolicySHA256)
	}
	if rec.Custody.PolicySerial != h.PolicySerial || rec.Custody.PolicySHA256 != h.PolicySHA256 {
		t.Fatalf("the record names the policy serial %d (%s), the heartbeat serial %d (%s)", rec.Custody.PolicySerial, rec.Custody.PolicySHA256, h.PolicySerial, h.PolicySHA256)
	}
}
