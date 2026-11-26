// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// A signed policy is read as written, and as every reader reads it
// (finding A6-10): nothing after the document; no name given twice in one
// object, nor twice but for the case of its letters — a decoder takes the
// last, another reader the first; and no name that matches a field only
// by its letters folded — a reader that matches names exactly reads that
// field as absent, while the host reads it as set. The operator's signed
// meaning stays the host's either way (the signature is over what was
// read); what is refused is a file that shows something else to whoever
// inspects it.
func TestAPolicyIsReadAsWrittenAndAsEveryReaderReadsIt(t *testing.T) {
	opPub, op := operatorKey(t)
	sPub, _ := operatorKey(t)
	p := testPolicy(sPub)
	p.QuarantineSeconds = 3600
	signed, err := Sign(p, op)
	must(t, err)
	raw, err := json.MarshalIndent(signed, "", "  ")
	must(t, err)
	if _, err := Parse(raw, opPub, "operator-1"); err != nil {
		t.Fatalf("the policy as acpctl writes it: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func([]byte) []byte
		want string
	}{
		"a document after it": {func(r []byte) []byte { return append(r, []byte("\n{}")...) }, "trailing data"},
		"a brace after it":    {func(r []byte) []byte { return append(r, '}') }, "trailing data"},
		"a name given twice": {func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"quarantine_seconds": 3600`), []byte(`"quarantine_seconds": 0, "quarantine_seconds": 3600`), 1)
		}, `"quarantine_seconds" is given twice`},
		"a name given twice but for its case": {func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"quarantine_seconds": 3600`), []byte(`"quarantine_seconds": 0, "QUARANTINE_SECONDS": 3600`), 1)
		}, `"QUARANTINE_SECONDS" is given twice`},
		"a name that matches a field only by its case": {func(r []byte) []byte {
			return bytes.Replace(r, []byte(`"quarantine_seconds": 3600`), []byte(`"Quarantine_Seconds": 3600`), 1)
		}, `"Quarantine_Seconds"`},
	} {
		edited := tc.edit(raw)
		if bytes.Equal(edited, raw) {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if _, err := Parse(edited, opPub, "operator-1"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// A duration of the policy is one that time.Duration holds: a number of
// seconds past it wraps to a negative duration — a quarantine of 10^10
// seconds would quarantine nothing — and is refused (finding A6-10).
func TestAPolicysDurationsAreDurations(t *testing.T) {
	_, op := operatorKey(t)
	sPub, _ := operatorKey(t)
	for name, edit := range map[string]func(p *Policy){
		"quarantine_seconds":        func(p *Policy) { p.QuarantineSeconds = 1e10 },
		"max_rpo_seconds":           func(p *Policy) { p.MaxRPOSeconds = 1e10 },
		"heartbeat_timeout_seconds": func(p *Policy) { p.Triggers.HeartbeatTimeoutSeconds = 1e10 },
		"stopped_grace_seconds":     func(p *Policy) { p.Triggers.StoppedGraceSeconds = 1e10 },
	} {
		p := testPolicy(sPub)
		edit(&p)
		if _, err := Sign(p, op); err == nil || !strings.Contains(err.Error(), name+" 10000000000") {
			t.Errorf("%s of 10^10 seconds: %v", name, err)
		}
	}
	p := testPolicy(sPub)
	p.QuarantineSeconds = math.MaxInt64 / int64(time.Second)
	if _, err := Sign(p, op); err != nil {
		t.Fatalf("a quarantine of the longest duration: %v", err)
	}
}
