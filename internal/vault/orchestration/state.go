// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package orchestration

// State names one of the nine stages, or one of the two terminal states.
// TransitionTable says which transitions are legal; any other is a program
// bug.
type State uint8

const (
	// StateUnstarted is the zero value — no request yet admitted.
	StateUnstarted State = iota

	// Nine operational stages, in canonical order (ADR 0015).
	StateRequest         // stage 1 — intake
	StateTrust           // stage 2 — attestation
	StateSession         // stage 3 — trusted session issued
	StateDisclosure      // stage 4 — staged disclosure authorized
	StateExternalCompute // stage 5 — delegated compute
	StateReturn          // stage 6 — candidate returned
	StateValidation      // stage 7 — three-dimension validation
	StateRelease         // stage 8 — release decision constructed
	StateAudit           // stage 9 — audit chain closed for this flow

	// Terminal states.

	// StateReleaseAuthorized is the terminal of a flow that released: all
	// nine stages are done, ReleaseDecision.Release is true, and the audit
	// log holds the decision.
	StateReleaseAuthorized

	// StateIncidentTerminated is the terminal of a flow that released
	// nothing: an incident ended it, or a refusal did. Its session, where
	// it had one, is invalidated, and the flow cannot resume.
	StateIncidentTerminated
)

// String returns a stable, lowercase identifier for s. These identifiers
// appear in AuditEvent payloads.
func (s State) String() string {
	switch s {
	case StateUnstarted:
		return "unstarted"
	case StateRequest:
		return "request"
	case StateTrust:
		return "trust"
	case StateSession:
		return "session"
	case StateDisclosure:
		return "disclosure"
	case StateExternalCompute:
		return "external_compute"
	case StateReturn:
		return "return"
	case StateValidation:
		return "validation"
	case StateRelease:
		return "release"
	case StateAudit:
		return "audit"
	case StateReleaseAuthorized:
		return "release_authorized"
	case StateIncidentTerminated:
		return "incident_terminated"
	default:
		return "invalid"
	}
}

// IsTerminal reports whether s is a flow-terminal state. No transitions
// are permitted out of a terminal state — a new flow requires a new
// RecoveryRequest and therefore a new state machine instance.
func (s State) IsTerminal() bool {
	return s == StateReleaseAuthorized || s == StateIncidentTerminated
}

// Transition describes one legal state transition.
type Transition struct {
	From State
	To   State
	// Trigger is a stable identifier for the event that moves the machine,
	// e.g. "attestation.allow", "validation.pass", "incident.detected".
	Trigger string
}

// TransitionTable is the exhaustive list of legal transitions.
// Machine.Advance refuses any other with CodeIllegalTransition, and the
// machine does not move.
//
// The stages stand first, in their order, and the arcs of an incident
// after them: one from every stage in IncidentCapableStates.
var TransitionTable = buildTransitionTable()

// IncidentCapableStates are the stages that an incident can end: every one of
// the nine.
var IncidentCapableStates = []State{
	StateRequest,
	StateTrust,
	StateSession,
	StateDisclosure,
	StateExternalCompute,
	StateReturn,
	StateValidation,
	StateRelease,
	StateAudit,
}

// happyPathTransitions covers the non-incident operational progression,
// including the non-release terminations on a failed or conditional-fail
// validation.
var happyPathTransitions = []Transition{
	// Entry
	{From: StateUnstarted, To: StateRequest, Trigger: "request.received"},

	// Stage 1 → Stage 2
	{From: StateRequest, To: StateTrust, Trigger: "request.validated"},

	// Stage 2 → Stage 3 where trust admits the peer. Where it denies it, the
	// flow goes to Stage 8 for a signed refusal.
	{From: StateTrust, To: StateSession, Trigger: "attestation.allow"},
	{From: StateTrust, To: StateRelease, Trigger: "attestation.deny"},

	// Stage 3 → Stage 4
	{From: StateSession, To: StateDisclosure, Trigger: "session.issued"},

	// Stage 4 → Stage 5
	{From: StateDisclosure, To: StateExternalCompute, Trigger: "manifest.dispatched"},

	// Stage 4 → Stage 8 where the operator's stop list, asked again before the
	// disclosure, denies the peer it admitted: nothing is disclosed.
	{From: StateDisclosure, To: StateRelease, Trigger: "attestation.deny"},

	// Stage 5 → Stage 6
	{From: StateExternalCompute, To: StateReturn, Trigger: "candidate.received"},

	// Stage 6 → Stage 7
	{From: StateReturn, To: StateValidation, Trigger: "return.accepted"},

	// Stage 7 → Stage 8 on any verdict (pass, fail, conditional_fail).
	// The Release/Reason coupling is in the release_decision contract.
	{From: StateValidation, To: StateRelease, Trigger: "validation.completed"},

	// Stage 8 → Stage 9 (audit closes regardless of release=true/false).
	{From: StateRelease, To: StateAudit, Trigger: "decision.signed"},

	// Stage 9 → happy-path terminal on release=true; non-terminal audit
	// closure on release=false still terminates the flow, distinguished by
	// the trigger code.
	{From: StateAudit, To: StateReleaseAuthorized, Trigger: "audit.sealed.release_true"},
	{From: StateAudit, To: StateIncidentTerminated, Trigger: "audit.sealed.release_false"},
}

// buildTransitionTable concatenates the hand-listed happy-path transitions
// with the auto-generated incident arcs.
func buildTransitionTable() []Transition {
	out := make([]Transition, 0, len(happyPathTransitions)+len(IncidentCapableStates))
	out = append(out, happyPathTransitions...)
	for _, s := range IncidentCapableStates {
		out = append(out, Transition{
			From:    s,
			To:      StateIncidentTerminated,
			Trigger: "incident.detected",
		})
	}
	return out
}
