// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"errors"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
)

// Why it could not be found out whether there is a chain to follow is said once
// for as long as it stands, and anew where it was found out in between.
func TestRing_WhyNothingCouldBeFollowedIsSaidOnce(t *testing.T) {
	r := newRing(t)
	cfg := r.executorConfig(2)
	reads := cfg.Events
	var unread error
	cfg.Events = func() ([]audit_event.AuditEvent, error) {
		if unread != nil {
			return nil, unread
		}
		return reads()
	}
	ex, err := New(cfg)
	must(t, err)
	said := 0
	for _, look := range []struct {
		why error
		new int
	}{{errors.New("the log does not read"), 1}, {nil, 0}, {errors.New("the log does not read"), 1}, {errors.New("the log is another's"), 1}} {
		unread = look.why
		for range 3 {
			if rep, ok, err := ex.FollowIfCarriedOut(); err != nil || ok || rep.Status != "" {
				t.Fatalf("%v: %+v, %t, %v", look.why, rep, ok, err)
			}
		}
		said += look.new
		if n := strings.Count(r.custodians[1].log.String(), "whether the others carried the failover out could not be found out"); n != said {
			t.Fatalf("%v: said %d times, want %d:\n%s", look.why, n, said, r.custodians[1].log.String())
		}
	}
}
