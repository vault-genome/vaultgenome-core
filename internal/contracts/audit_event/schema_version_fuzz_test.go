// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package audit_event

import (
	"testing"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// FuzzAuditEvent_SchemaVersionRangeGate pins the AuditEvent.Validate
// schema-version admission rule:
//
//   - SchemaVersion in [SchemaVersionMin, SchemaVersionMax] → accepted.
//   - SchemaVersion outside that closed range → rejected with a
//     Structural error under CodeSchemaVersionUnsupported.
//
// The range is the boundary of compatibility: a reader refuses an event
// of a later version than its own, because it does not know the kinds
// that came with it. The fuzz driver sweeps every uint16 value.
//
// The file is in package audit_event, not in its _test package, for
// validFixture of audit_event_test.go.
func FuzzAuditEvent_SchemaVersionRangeGate(f *testing.F) {
	// Seed the corners the fuzz engine should explore first: the two
	// boundary values, one below the floor, one above the ceiling, and
	// the unsigned-integer extremes.
	f.Add(uint16(0))            // below floor (rejected)
	f.Add(SchemaVersionMin - 1) // == 0, as above
	f.Add(SchemaVersionMin)     // floor (accepted)
	f.Add(SchemaVersionCurrent) // current (accepted)
	f.Add(SchemaVersionMax)     // ceiling (accepted)
	f.Add(SchemaVersionMax + 1) // above ceiling (rejected)
	f.Add(uint16(100))          // distant future (rejected)
	f.Add(uint16(65535))        // uint16 ceiling (rejected)

	f.Fuzz(func(t *testing.T, sv uint16) {
		t.Parallel()

		e := validFixture()
		e.SchemaVersion = sv
		err := e.Validate()

		inRange := sv >= SchemaVersionMin && sv <= SchemaVersionMax
		if inRange {
			if err != nil {
				t.Fatalf("in-range SchemaVersion %d was rejected: %v", sv, err)
			}
			return
		}

		// Out of range: it MUST be rejected with the code of the range gate.
		// Another code would mean that a later check caught it, and that
		// something gets past the gate.
		if err == nil {
			t.Fatalf("out-of-range SchemaVersion %d (min=%d max=%d) was accepted",
				sv, SchemaVersionMin, SchemaVersionMax)
		}
		if got := shared_errors.CodeOf(err); got != shared_errors.CodeSchemaVersionUnsupported {
			t.Fatalf("out-of-range SchemaVersion %d: expected code %q, got %q (err=%v)",
				sv, shared_errors.CodeSchemaVersionUnsupported, got, err)
		}
		if got := shared_errors.CategoryOf(err); got != shared_errors.CategoryStructural {
			t.Fatalf("out-of-range SchemaVersion %d: expected category Structural, got %v (err=%v)",
				sv, got, err)
		}
	})
}

// TestAuditEvent_SchemaVersionRangeGate_ExplicitBoundaries runs the
// boundary values as named cases, which can be read without the fuzz
// corpus.
func TestAuditEvent_SchemaVersionRangeGate_ExplicitBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		sv        uint16
		wantError bool
	}{
		{"zero (below floor)", 0, true},
		{"floor", SchemaVersionMin, false},
		{"current", SchemaVersionCurrent, false},
		{"ceiling", SchemaVersionMax, false},
		{"one above ceiling", SchemaVersionMax + 1, true},
		{"uint16 max", 65535, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := validFixture()
			e.SchemaVersion = tc.sv
			err := e.Validate()
			if tc.wantError {
				if err == nil {
					t.Fatalf("sv=%d: expected error, got nil", tc.sv)
				}
				if got := shared_errors.CodeOf(err); got != shared_errors.CodeSchemaVersionUnsupported {
					t.Fatalf("sv=%d: got code %q, want %q", tc.sv, got,
						shared_errors.CodeSchemaVersionUnsupported)
				}
			} else if err != nil {
				t.Fatalf("sv=%d: unexpected error: %v", tc.sv, err)
			}
		})
	}
}
