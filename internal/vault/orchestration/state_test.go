// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package orchestration

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// CanTransition reports whether (from → to) under the given trigger is a
// legal transition. trigger may be empty to match any transition between
// the two states.
func CanTransition(from, to State, trigger string) bool {
	for _, tr := range TransitionTable {
		if tr.From == from && tr.To == to {
			if trigger == "" || tr.Trigger == trigger {
				return true
			}
		}
	}
	return false
}

// LegalTransitions returns the set of (To, Trigger) pairs reachable from
// the given state.
func LegalTransitions(from State) []Transition {
	var out []Transition
	for _, tr := range TransitionTable {
		if tr.From == from {
			out = append(out, tr)
		}
	}
	return out
}

func TestState_String_Stable(t *testing.T) {
	t.Parallel()
	cases := map[State]string{
		StateUnstarted:          "unstarted",
		StateRequest:            "request",
		StateTrust:              "trust",
		StateSession:            "session",
		StateDisclosure:         "disclosure",
		StateExternalCompute:    "external_compute",
		StateReturn:             "return",
		StateValidation:         "validation",
		StateRelease:            "release",
		StateAudit:              "audit",
		StateReleaseAuthorized:  "release_authorized",
		StateIncidentTerminated: "incident_terminated",
	}
	for s, want := range cases {
		require.Equal(t, want, s.String(), "state identifier must be stable (audit payloads depend on it)")
	}
}

func TestIsTerminal(t *testing.T) {
	t.Parallel()
	require.True(t, StateReleaseAuthorized.IsTerminal())
	require.True(t, StateIncidentTerminated.IsTerminal())

	nonTerminal := []State{
		StateUnstarted, StateRequest, StateTrust, StateSession,
		StateDisclosure, StateExternalCompute, StateReturn,
		StateValidation, StateRelease, StateAudit,
	}
	for _, s := range nonTerminal {
		require.False(t, s.IsTerminal(), "state %s must not be terminal", s)
	}
}

func TestHappyPath_CanTransition(t *testing.T) {
	t.Parallel()
	// End-to-end happy path through all nine stages.
	steps := []struct {
		from, to State
		trigger  string
	}{
		{StateUnstarted, StateRequest, "request.received"},
		{StateRequest, StateTrust, "request.validated"},
		{StateTrust, StateSession, "attestation.allow"},
		{StateSession, StateDisclosure, "session.issued"},
		{StateDisclosure, StateExternalCompute, "manifest.dispatched"},
		{StateExternalCompute, StateReturn, "candidate.received"},
		{StateReturn, StateValidation, "return.accepted"},
		{StateValidation, StateRelease, "validation.completed"},
		{StateRelease, StateAudit, "decision.signed"},
		{StateAudit, StateReleaseAuthorized, "audit.sealed.release_true"},
	}
	for _, step := range steps {
		require.True(t, CanTransition(step.from, step.to, step.trigger), "happy-path arc %s → %s [%s] must exist", step.from, step.to, step.trigger)
	}
}

func TestIncidentArcs_ExistFromEveryOperationalStage(t *testing.T) {
	t.Parallel()
	nine := []State{StateRequest, StateTrust, StateSession, StateDisclosure, StateExternalCompute, StateReturn, StateValidation, StateRelease, StateAudit}
	require.Equal(t, nine, IncidentCapableStates)
	for _, s := range nine {
		require.True(t, CanTransition(s, StateIncidentTerminated, "incident.detected"), "state %s must allow incident termination", s)
	}
}

func TestNoTransitionsOutOfTerminal(t *testing.T) {
	t.Parallel()
	for _, terminal := range []State{StateReleaseAuthorized, StateIncidentTerminated} {
		require.Empty(t, LegalTransitions(terminal), "terminal state %s must have no outgoing transitions", terminal)
	}
}

func TestCanTransition_IllegalReturnsFalse(t *testing.T) {
	t.Parallel()
	// Skip trust → audit directly — that bypasses session issuance.
	require.False(t, CanTransition(StateTrust, StateAudit, ""))
	// Validation → Session is a backward edge, must not exist.
	require.False(t, CanTransition(StateValidation, StateSession, ""))
	// Unknown trigger on an otherwise legal arc.
	require.False(t, CanTransition(StateRequest, StateTrust, "not.a.real.trigger"))
}

func TestCanTransition_EmptyTriggerMatchesAny(t *testing.T) {
	t.Parallel()
	require.True(t, CanTransition(StateRequest, StateTrust, ""))
}

func TestTransitionTable_NonEmpty(t *testing.T) {
	t.Parallel()
	require.NotEmpty(t, TransitionTable)
	require.Greater(t, len(TransitionTable), len(happyPathTransitions), "incident arcs must have been appended")
}

func TestLegalTransitions_Request(t *testing.T) {
	t.Parallel()
	got := LegalTransitions(StateRequest)
	// StateRequest has: → StateTrust (happy), → StateIncidentTerminated (incident)
	require.Len(t, got, 2)
}
