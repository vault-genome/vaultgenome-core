// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// The two ends of the move a policy that names one standby names, as what
// carries the move out reads them: the primary's sentinel — its key, its
// TEE when the policy pins it, its arming when the policy names it — and
// the standby, with its own sentinel when the policy names that. The
// standby's sentinel is always under its chip and held to no arming.
func TestPolicy_TheTwoEndsOfItsMove(t *testing.T) {
	primary, _ := operatorKey(t)
	own, _ := operatorKey(t)
	attestor, _ := operatorKey(t)
	pinned, another := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	arming := strings.Repeat("a7", 32)

	// A policy that pins neither the primary's TEE nor an arming, and names
	// no sentinel for the standby.
	plain := testPolicy(primary)
	from, to := plain.primarySentinel(), plain.standby()
	if from.Key.Suite != primary.Suite || !bytes.Equal(from.Key.Bytes, primary.Bytes) || from.ID != sentinel.KeyID(primary) {
		t.Fatalf("the primary's sentinel is %+v", from)
	}
	if from.Pinned || from.Kind != "" || from.Allows(pinned) || from.Arming != "" || from.CountsArming(arming) != nil || from.CountsArming("") != nil {
		t.Fatalf("a primary the policy pins nothing of is read as %+v", from)
	}
	if to.Kind != string(tee.ProviderSimulated) || to.Endpoint != "https://standby.example:8443" || !slices.Equal(to.Measurements, plain.Standby.Measurements) || to.Sentinel != nil {
		t.Fatalf("the standby is %+v", to)
	}
	if !to.Allows(tee.ProviderSimulated, standbyMeasurement()) || to.Allows(tee.ProviderSimulated, another) || to.Allows("aws-nitro", standbyMeasurement()) {
		t.Fatal("the standby does not allow what the policy allows, and that alone")
	}
	if to.Allows(tee.ProviderSimulated, standbyMeasurement()) != plain.Allows(tee.ProviderSimulated, standbyMeasurement()) {
		t.Fatal("the standby and the policy disagree on where a genome may go")
	}

	// A policy that pins the primary's TEE and names its sentinel's arming.
	held := testPolicy(primary)
	held.Primary = &Primary{Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(pinned)}, AttestorPublicKey: attestor.Bytes}
	held.SentinelArming = arming
	from = held.primarySentinel()
	if !from.Pinned || from.Kind != string(tee.ProviderSimulated) || !from.Allows(pinned) || from.Allows(another) || !bytes.Equal(from.AttestorPublicKey, attestor.Bytes) {
		t.Fatalf("a pinned primary is read as %+v", from)
	}
	if from.Arming != arming || from.CountsArming(arming) != nil {
		t.Fatalf("the arming the policy names: %+v", from)
	}
	for said, want := range map[string]string{"": "it names no arming of the sentinel", strings.Repeat("b8", 32): "it stands on the arming"} {
		err := from.CountsArming(said)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("a word on the arming %q: %v", said, err)
		}
		if again := held.CountsArming(said); again == nil || again.Error() != err.Error() {
			t.Fatalf("the policy and the pin say of the arming %q: %v and %v", said, again, err)
		}
	}

	// A policy that names the standby's own sentinel.
	goes := v2Policy(primary, own, attestor)
	goes.SentinelArming = arming
	to = goes.standby()
	s := to.Sentinel
	if s == nil || !bytes.Equal(s.Key.Bytes, own.Bytes) || s.ID != sentinel.KeyID(own) || s.ID == goes.primarySentinel().ID {
		t.Fatalf("the standby's own sentinel is %+v", s)
	}
	if !s.Pinned || s.Kind != goes.Standby.Kind || !slices.Equal(s.Measurements, goes.Standby.Sentinel.Measurements) || !bytes.Equal(s.AttestorPublicKey, attestor.Bytes) {
		t.Fatalf("the standby's own sentinel is pinned as %+v", s)
	}
	if !s.Allows(bytes.Repeat([]byte{0x6b}, 32)) || s.Allows(standbyMeasurement()) {
		t.Fatal("the standby's sentinel is held to the measurements the policy pins for it, and not to the standby's")
	}
	if s.Arming != "" || s.CountsArming("") != nil || s.CountsArming(strings.Repeat("b8", 32)) != nil {
		t.Fatalf("the standby's sentinel is held to an arming: %+v", s)
	}
}
