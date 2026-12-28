//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"strings"
	"testing"
)

// The rule every machine of a rig is held to when its test ends
// (unnamedShares) is itself held to what it is to find: a log on which a
// key went with a share its record does not name, and logs on which every
// key went with all of its named.
func TestCustodyLog_ADestructionNamesEveryShareTakenWithItsKey(t *testing.T) {
	event := func(kind string, payload map[string]any) auditEvent {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return auditEvent{Kind: kind, Payload: raw}
	}
	held := func(tag, keyID string) auditEvent {
		return event("KEY_SHARE_HELD", map[string]any{"escrow_key": tag, "key_id": keyID})
	}
	gone := func(tag string, keyIDs ...string) auditEvent {
		return event("KEY_SHARE_DESTROYED", map[string]any{"escrow_key": tag, "key_ids": keyIDs})
	}
	// A share kept of a re-dealing, destroyed: it names the re-dealing, and
	// no key of the custodian's.
	unkept := event("KEY_SHARE_DESTROYED", map[string]any{"redealing": "11", "key_id": "genome-a-g0-1"})
	other := event("FAILOVER_DECIDED", map[string]any{"escrow_key": "k0"})

	for name, log := range map[string][]auditEvent{
		"nothing destroyed":                         {held("k0", "genome-a-g0-1"), held("k1", "genome-a-g1-2")},
		"a key of one share":                        {held("k0", "genome-a-g0-1"), gone("k0", "genome-a-g0-1"), held("k1", "genome-a-g1-2")},
		"a key that took no share":                  {held("k1", "genome-a-g1-2"), gone("k0")},
		"a key of two chains, both named":           {held("k0", "genome-a-g0-1"), other, held("k0", "genome-b-g1-3"), gone("k0", "genome-a-g0-1", "genome-b-g1-3")},
		"a key that names more than it took":        {held("k0", "genome-a-g0-1"), gone("k0", "genome-a-g0-1", "genome-a-g1-2")},
		"a share of a re-dealing destroyed":         {held("k0", "genome-a-g0-1"), unkept},
		"a share taken with another key, not named": {held("k0", "genome-a-g0-1"), held("k1", "genome-b-g1-3"), gone("k0", "genome-a-g0-1")},
		"a share under no key of the custodian's":   {event("KEY_SHARE_HELD", map[string]any{"key_id": "genome-a-g0-1"}), gone("k0")},
		"an event of another kind that names a key": {other, gone("k0")},
	} {
		if got := unnamedShares(log); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}

	// The escrow key of the policy opened the primary's generation 0 and,
	// after the failover, the standby's generation 1; the keeper of the
	// closed chain destroyed it on the primary's generation alone.
	got := unnamedShares([]auditEvent{held("k0", "genome-a-g0-1"), held("k1", "genome-a-g1-2"), other, held("k0", "genome-b-g1-3"), gone("k1", "genome-a-g1-2"), gone("k0", "genome-a-g0-1")})
	if len(got) != 1 || !strings.Contains(got[0], "event 6: the key k0 is destroyed") || !strings.Contains(got[0], "its share of genome-b-g1-3, which the record does not name") {
		t.Fatalf("a key that went with a share its record does not name: %v", got)
	}
	// Two keys, each with a share not named; and a record that does not read.
	got = unnamedShares([]auditEvent{held("k0", "genome-a-g0-1"), held("k1", "genome-a-g1-2"), gone("k0"), gone("k1", "genome-a-g0-1"),
		{Kind: "KEY_SHARE_DESTROYED", Payload: json.RawMessage(`{"escrow_key":7}`)}})
	if len(got) != 3 || !strings.Contains(got[0], "genome-a-g0-1") || !strings.Contains(got[1], "genome-a-g1-2") || !strings.Contains(got[2], "event 5, KEY_SHARE_DESTROYED") {
		t.Fatalf("two keys that went with shares their records do not name, and a record that does not read: %v", got)
	}
	// A key is destroyed once: what the log has under its tag after that is
	// counted anew.
	if got := unnamedShares([]auditEvent{held("k0", "genome-a-g0-1"), gone("k0", "genome-a-g0-1"), gone("k0")}); len(got) != 0 {
		t.Fatalf("a key named in two records, the second after its shares were named: %v", got)
	}
}
