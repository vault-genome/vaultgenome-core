// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// jargon is what a person on the page must never have to ask about.
var jargon = regexp.MustCompile(`(?i)attest|measurement|genome|sev-snp|tdx|vlek|vcek|tcb|\bgate\b|\bexact\b|\bequivalent\b|nonce|hash|token|manifest|disclosure|bbolt|fixture|кворум|аттест|геном|хеш|хэш`)

func noJargon(t *testing.T, where, text string) {
	t.Helper()
	require.Falsef(t, jargon.MatchString(text), "%s: %q", where, text)
}

// saysFirst holds an error to be told as what it is, and why after that.
func saysFirst(t *testing.T, err, what error) {
	t.Helper()
	require.ErrorIs(t, err, what)
	require.True(t, strings.HasPrefix(err.Error(), what.Error()+": "), err)
}

func event(kind audit_event.Kind, payload any) audit_event.AuditEvent {
	raw, _ := json.Marshal(payload)
	return audit_event.AuditEvent{Kind: kind, Payload: raw, OccurredAt: time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)}
}

// Every record a server can write reads in plain words, in both languages.
func TestEveryRecordReadsPlainly(t *testing.T) {
	kinds := []audit_event.Kind{
		audit_event.KindRequestReceived, audit_event.KindTrustEvaluated, audit_event.KindSessionIssued, audit_event.KindSessionInvalidated,
		audit_event.KindDisclosureAuthorized, audit_event.KindManifestIssued, audit_event.KindCandidateReceived, audit_event.KindValidationStarted,
		audit_event.KindValidationDimension, audit_event.KindValidationFinding, audit_event.KindValidationCompleted, audit_event.KindReleaseDecided,
		audit_event.KindIncidentDetected, audit_event.KindIncidentTerminated, audit_event.KindDisclosureReceived, audit_event.KindReconstitutionDecided,
		audit_event.KindRecvValidationStarted, audit_event.KindRecvValidationCompleted, audit_event.KindCrossCloudHandshakeInitiated,
		audit_event.KindCrossCloudAttestationVerified, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted,
		audit_event.KindKeyReleaseDenied, audit_event.KindFailoverDecided, audit_event.KindAuditSegmentClosed,
	}
	payloads := []map[string]any{
		{}, {"requester_identity": "person:Anna"}, {"requester_identity": "operator:rest"}, {"outcome": "allow"}, {"outcome": "deny", "reason": "trust.operator_stop"},
		{"outcome": "deny", "reason": "trust.other"}, {"outcome": "deny", "reason": trust.ReasonMeasurementRevoked}, {"detail": map[string]any{"level": "EXACT", "fixtures": 6}}, {"detail": map[string]any{"level": "EQUIVALENT", "fixtures": 6}},
		{"detail": map[string]any{"level": "FAIL"}}, {"release": true}, {"release": false},
	}
	for _, lang := range []string{"ru", "en"} {
		for _, k := range kinds {
			for _, p := range payloads {
				line, ok := describe(event(k, p), 3, lang)
				require.True(t, ok, k)
				require.NotEmpty(t, line.Text, k)
				noJargon(t, string(k), line.Text)
			}
		}
		for _, a := range []string{console.ActionPersonJoined, console.ActionPersonRemoved, console.ActionInviteMade, console.ActionStopReady, console.ActionStopSet, console.ActionStopLifted, console.ActionMoveOrdered, console.ActionModelReleased, console.ActionModelSent} {
			line, ok := describe(event(audit_event.KindConsoleAction, console.ActionPayload{Action: a, Person: "Anna", Subject: "Oleg", Role: console.RoleViewer, Reason: "why"}), 3, lang)
			require.True(t, ok, a)
			require.True(t, strings.Contains(line.Text, "Anna") || strings.Contains(line.Text, "Oleg"), a)
			noJargon(t, a, line.Text)
		}
		line, ok := describe(event(audit_event.KindConsoleAction, console.ActionPayload{Action: console.ActionModelReceived, Person: "AWS Ohio (server)", Bundle: "gen.genome"}), 3, lang)
		require.True(t, ok)
		require.Contains(t, line.Text, "AWS Ohio")
		require.NotContains(t, line.Text, "(server)", "a server is not called a server twice")
		line, ok = describe(event(audit_event.KindConsoleAction, console.ActionPayload{Action: console.ActionModelReceived, Person: "AWS Ohio (server)", Bundle: "gen.genome.escrow"}), 3, lang)
		require.True(t, ok)
		require.True(t, line.Minor, "the key's arrival is a step")
		line, ok = describe(event(audit_event.KindConsoleAction, console.ActionPayload{Action: console.ActionPersonJoined, Person: "AWS Ohio (server)", Role: console.RolePeer}), 3, lang)
		require.True(t, ok)
		require.True(t, line.Minor, "a server's place on the list is a step of the move")
		for _, s := range []string{"unstarted", "request", "trust", "session", "disclosure", "external_compute", "return", "validation", "release", "audit"} {
			for _, status := range []string{"queued", "running"} {
				text, step := stageText(lang, console.JobSummary{Status: status, State: s})
				noJargon(t, s, text)
				require.GreaterOrEqual(t, step, 1)
				require.LessOrEqual(t, step, checkSteps)
			}
		}
	}
	stale, ok := describe(event(audit_event.KindTrustEvaluated, map[string]any{"outcome": "deny", "code": evidenceStaleCode}), 0, "ru")
	require.True(t, ok)
	require.True(t, stale.Minor, "a worker told to attest again is routine")
	require.NotEqual(t, toneBad, stale.Tone)
	_, ok = describe(event(audit_event.KindConsoleAction, console.ActionPayload{Action: "something new"}), 0, "ru")
	require.False(t, ok, "an unknown action is not guessed at")
}

// aServer is one that this program knows as it is told here, and that nothing
// asks.
func aServer(t *testing.T, provider tee.Provider, knows func(a *App, k *known)) (*App, *server) {
	t.Helper()
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	s := &server{id: "x", provider: provider, pass: console.Pass{ServerLabel: "Bank 1"}, you: console.Person{Name: "Anna", Role: console.RoleOwner}, known: &known{}}
	knows(a, s.known)
	a.servers[s.id] = s
	return a, s
}

func testOverview(t *testing.T, st console.State, provider tee.Provider, events []audit_event.AuditEvent, lang string) Overview {
	t.Helper()
	a, s := aServer(t, provider, func(a *App, k *known) {
		st.People = append(st.People, console.Person{Name: "Anna", Role: console.RoleOwner, PublicKeyHex: a.publicKeyHex()})
		k.events, k.last = events, &checkResult{At: time.Now(), State: st}
	})
	return a.overview(s, lang)
}

// plainly holds all that a page says of a server to plain words, in the one
// language and the other.
func plainly(t *testing.T, a *App, s *server) Overview {
	t.Helper()
	ru, en := a.overview(s, "ru"), a.overview(s, "en")
	for _, o := range []Overview{ru, en} {
		require.NotEmpty(t, o.Headline)
		require.NotEmpty(t, o.Subline)
		for _, text := range []string{o.Headline, o.Subline, o.Where} {
			noJargon(t, o.Verdict, text)
		}
		for _, l := range o.Lines {
			noJargon(t, l.Title, l.Title)
			noJargon(t, l.Title, l.Text)
		}
	}
	require.Equal(t, ru.Verdict, en.Verdict)
	require.NotEqual(t, ru.Headline, en.Headline)
	require.Len(t, ru.Lines, len(en.Lines))
	return en
}

// What the page says first follows from what was verified, and nothing on it
// needs a technician.
func TestOverviewVerdicts(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		o := testOverview(t, console.State{Audit: console.AuditState{Events: 0}}, tee.ProviderAWSSEVSNP, nil, lang)
		require.Equal(t, "attention", o.Verdict, "no restore yet, no backup server, nobody holds the stop")
		require.False(t, o.CanStop)

		st := console.State{Stop: console.StopState{HolderPublicKeyHex: "will be replaced", Serial: 3, StopAll: true}}
		o = testOverview(t, st, tee.ProviderAWSSEVSNP, nil, lang)
		require.Equal(t, "stopped", o.Verdict)
		require.True(t, o.Stopped)
	}

	// mine is the state of a server whose emergency stop is this person's.
	mine := func(a *App, stop console.StopState) *checkResult {
		stop.HolderPublicKeyHex = a.publicKeyHex()
		return &checkResult{At: time.Now(), State: console.State{Stop: stop}}
	}
	silent := &noAnswer{err: errors.New("dial tcp: i/o timeout")}
	for name, c := range map[string]struct {
		provider tee.Provider
		knows    func(a *App, k *known)
		is       func(t *testing.T, o Overview)
	}{
		"all is well": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last = mine(a, console.StopState{Serial: 1})
			k.events = aRestore("EXACT")
			a.servers["y"] = &server{id: "y", pass: console.Pass{ServerLabel: "Bank 2"}, you: console.Person{Role: console.RoleOwner}, known: &known{}}
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "ok", o.Verdict)
			require.True(t, o.CanStop && o.CanMove)
			require.EqualValues(t, 1, o.StopSerial)
			require.Len(t, o.Targets, 1)
			require.NotNil(t, lineTitled(o, "exactly the same"))
		}},
		"the model came back within tolerance": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last, k.events = mine(a, console.StopState{Serial: 1}), aRestore("EQUIVALENT")
		}, func(t *testing.T, o Overview) {
			require.Nil(t, lineTitled(o, "exactly the same"))
			require.Equal(t, toneOK, lineTitled(o, "within tolerance").Tone)
		}},
		"the proof failed": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.unproven = mine(a, console.StopState{Serial: 1}), http.ErrBodyNotAllowed
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "unproven", o.Verdict, "a failed proof outranks everything remembered")
			require.Len(t, o.Lines, 1)
			require.True(t, o.CanStop, "a stop asks for no proof")
			require.False(t, o.CanMove)
		}},
		"the proof failed of a stopped one": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.unproven = mine(a, console.StopState{Serial: 2, StopAll: true}), http.ErrBodyNotAllowed
		}, func(t *testing.T, o Overview) {
			require.True(t, o.Stopped)
			require.False(t, o.CanStop, "there is nothing to stop, and nothing is lifted without a proof")
		}},
		"it was never asked": {tee.ProviderAWSSEVSNP, func(*App, *known) {}, func(t *testing.T, o Overview) {
			require.Equal(t, "unknown", o.Verdict)
			require.Empty(t, o.Lines)
			require.True(t, o.CanStop, "whoever owns it may hold its stop")
			require.False(t, o.Stopped || o.CanMove)
		}},
		"it was never asked, and its stop is somebody's": {tee.ProviderAWSSEVSNP, func(_ *App, k *known) {
			k.stood = &console.StopState{HolderPublicKeyHex: "ab", Serial: 4}
		}, func(t *testing.T, o Overview) {
			require.False(t, o.CanStop)
		}},
		"it was never asked, and was stopped when it was last known": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.stood = &console.StopState{HolderPublicKeyHex: a.publicKeyHex(), Serial: 4, StopAll: true}
		}, func(t *testing.T, o Overview) {
			require.True(t, o.CanStop)
			require.False(t, o.Stopped, "what was so before says nothing of now")
			require.Zero(t, o.StopSerial, "and nothing is lifted by it")
		}},
		"no word of the chip's maker": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.lastErr = mine(a, console.StopState{Serial: 1}), fmt.Errorf("the check: %w: dial tcp: i/o timeout", tee.ErrUnreachable)
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "unverified", o.Verdict)
			require.Contains(t, o.Subline, "That says nothing about the server itself. Below is what was last proved.")
			require.Equal(t, toneWarn, o.Lines[0].Tone)
			require.Contains(t, o.Lines[0].Text, "kdsintf.amd.com")
			require.NotNil(t, lineTitled(o, "The server is genuine"))
			require.True(t, o.CanStop && o.CanMove)
		}},
		"no word of the chip's maker, ever": {tee.ProviderGCPTDX, func(_ *App, k *known) {
			k.lastErr = tee.ErrUnreachable
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "unverified", o.Verdict)
			require.NotContains(t, o.Subline, "Below")
			require.Len(t, o.Lines, 1)
			require.Contains(t, o.Lines[0].Text, "api.trustedservices.intel.com")
		}},
		"it does not answer": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.lastErr = mine(a, console.StopState{Serial: 1}), silent
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "offline", o.Verdict)
			require.Contains(t, o.Headline, "No connection")
			require.Contains(t, o.Subline, "did not answer. Below is")
			require.True(t, o.CanStop)
		}},
		"it refuses the check": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.lastErr = mine(a, console.StopState{Serial: 1}), &apiError{Status: http.StatusForbidden, ErrorBody: console.ErrorBody{Code: "not_listed"}}
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "offline", o.Verdict)
			require.Contains(t, o.Headline, "did not let itself be checked", "it answers")
			require.Contains(t, o.Subline, "no longer have access")
		}},
		"it cannot read its stop": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last = mine(a, console.StopState{Serial: 3, Error: "rollback refused"})
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "stopped", o.Verdict)
			require.Contains(t, o.Headline, "gives out nothing")
			require.True(t, o.CanStop)
			require.False(t, o.CanMove)
		}},
		"it has no stop list, and its stop is somebody's who is not on its list": {tee.ProviderAWSSEVSNP, func(_ *App, k *known) {
			k.last = &checkResult{At: time.Now(), State: console.State{Stop: console.StopState{HolderPublicKeyHex: "b0", Error: "no such file"}}}
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "stopped", o.Verdict)
			require.False(t, o.CanStop || o.CanMove)
			require.Contains(t, lineTitled(o, "There is no decision").Text, "Only the holder of the stop button, who is not on this server's list, can")
		}},
		"it has no stop list, and did not prove itself": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.unproven = mine(a, console.StopState{Error: "no such file"}), http.ErrBodyNotAllowed
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "unproven", o.Verdict)
			require.True(t, o.CanStop, "a stop asks for no proof")
			require.False(t, o.Stopped, "and a lift does")
		}},
		"it took a stop, and answers no more": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last, k.lastErr = mine(a, console.StopState{Serial: 1}), silent
			k.took = &tookStop{at: time.Now(), state: console.StopState{HolderPublicKeyHex: a.publicKeyHex(), Serial: 2, StopAll: true}}
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "offline", o.Verdict)
			require.True(t, o.Stopped)
			require.EqualValues(t, 2, o.StopSerial)
			require.Contains(t, lineTitled(o, "The emergency stop is on").Text, "The server took this decision")
		}},
		"it took a stop, and never proved itself": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.unproven = http.ErrBodyNotAllowed
			k.took = &tookStop{at: time.Now(), state: console.StopState{HolderPublicKeyHex: a.publicKeyHex(), Serial: 2, StopAll: true}}
		}, func(t *testing.T, o Overview) {
			require.Equal(t, "unproven", o.Verdict)
			require.True(t, o.Stopped)
			require.Len(t, o.Lines, 2)
			require.Contains(t, o.Lines[1].Text, "Only Anna can lift the stop")
		}},
		"its stop is somebody else's on its list": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last = &checkResult{At: time.Now(), State: console.State{Stop: console.StopState{HolderPublicKeyHex: "b0", Serial: 1}, People: []console.Person{
				{Name: "Anna", Role: console.RoleOwner, PublicKeyHex: a.publicKeyHex()}, {Name: "Boris", Role: console.RoleOwner, PublicKeyHex: "b0"},
				{Name: "Vera", Role: console.RoleOwner, PublicKeyHex: "c0"},
			}}}
		}, func(t *testing.T, o Overview) {
			require.False(t, o.CanStop || o.CanMove)
			require.Contains(t, lineTitled(o, "The emergency stop is ready").Text, "The button belongs to: Boris.")
			for _, p := range o.People {
				require.Equal(t, p.Name == "Boris", p.HoldsStop, p.Name)
				require.Equal(t, p.Name == "Anna", p.You, p.Name)
			}
		}},
		"its stop is somebody's who is not on its list": {tee.ProviderAWSSEVSNP, func(a *App, k *known) {
			k.last = &checkResult{At: time.Now(), State: console.State{Stop: console.StopState{HolderPublicKeyHex: "b0", Serial: 1}}}
		}, func(t *testing.T, o Overview) {
			require.Contains(t, lineTitled(o, "The emergency stop is ready").Text, "someone who is not on this server's list")
		}},
		"its journal was found damaged, and reads well since": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last, k.events = mine(a, console.StopState{Serial: 1}), aRestore("EXACT")
			k.wrong = &shorterJournal{had: 5, has: 3}
		}, func(t *testing.T, o Overview) {
			require.Contains(t, lineTitled(o, "The journal is damaged").Text, "it had 5 and has 3")
			require.NotNil(t, lineTitled(o, "exactly the same"), "what it has now is read")
		}},
		"its journal is being read": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last, k.events = mine(a, console.StopState{Serial: 1}), aRestore("EXACT")
			k.last.n = 1
		}, func(t *testing.T, o Overview) {
			require.Nil(t, lineTitled(o, "The journal is intact"))
			require.Contains(t, lineTitled(o, "The journal is being read").Text, "Checked so far: 3")
			require.NotNil(t, lineTitled(o, "exactly the same"), "what was verified stays")
		}},
		"its journal was not read yet": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last = mine(a, console.StopState{Serial: 1})
			k.last.n = 1
		}, func(t *testing.T, o Overview) {
			require.Nil(t, lineTitled(o, "has not been checked"), "that would be known from the journal alone")
			require.Equal(t, toneInfo, lineTitled(o, "is not known yet").Tone)
		}},
		"its journal could not be read": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last, k.journalErr = mine(a, console.StopState{Serial: 1}), silent
		}, func(t *testing.T, o Overview) {
			require.NotNil(t, lineTitled(o, "The journal could not be read just now"))
			require.Nil(t, lineTitled(o, "has not been checked"), "that would be known from the journal alone")
			require.Equal(t, toneInfo, lineTitled(o, "is not known yet").Tone)
		}},
		"its journal is damaged, and reads no further": {tee.ProviderGCPSEVSNPVTPM, func(a *App, k *known) {
			k.last, k.journalErr = mine(a, console.StopState{Serial: 1}), &shorterJournal{had: 5, has: 3}
			k.last.n = 1
		}, func(t *testing.T, o Overview) {
			require.Contains(t, lineTitled(o, "The journal is damaged").Text, "it had 5 and has 3")
			require.NotNil(t, lineTitled(o, "is not known yet"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			a, s := aServer(t, c.provider, c.knows)
			c.is(t, plainly(t, a, s))
		})
	}
}

// Each line of the page says how one thing stands, in the one language and in
// the other.
func TestLines(t *testing.T) {
	is := func(line func(lang string) CheckLine, tone, title, text string) {
		t.Helper()
		en, ru := line("en"), line("ru")
		require.Equal(t, title, en.Title)
		require.Contains(t, en.Text, text)
		require.Equal(t, tone, en.Tone)
		require.Equal(t, tone, ru.Tone)
		require.NotEqual(t, en.Title, ru.Title)
		require.NotEqual(t, en.Text, ru.Text)
		for _, said := range []string{en.Title, en.Text, ru.Title, ru.Text} {
			noJargon(t, title, said)
		}
	}
	const never, lately, exact = "Bringing the model back has not been checked", "Bringing the model back has not been checked lately", "The model comes back exactly the same"
	for _, c := range []struct {
		last               *RestoreLine
		stopped, read, can bool
		first              int
		tone, title, text  string
	}{
		{nil, false, false, true, 0, toneInfo, "Whether bringing the model back was checked is not known yet", "has not been read yet"},
		{nil, false, true, true, 0, toneWarn, never, "Press “Test bringing the model back”."},
		{nil, false, true, false, 0, toneWarn, never, "Whoever may run checks begins it."},
		{nil, false, true, true, 1, toneWarn, lately, "The journal's newest records (2000) have no such check. Press"},
		{&RestoreLine{OK: true, Level: "EXACT", Matched: 6, Seconds: 8.24}, false, true, true, 0, toneOK, exact, "6 of 6 control answers matched, in 8.2 s."},
		{&RestoreLine{OK: true, Level: "EXACT", Matched: 6}, true, true, true, 5, toneOK, exact, "6 of 6 control answers matched."},
		{&RestoreLine{OK: true, Level: "EQUIVALENT", Matched: 6}, false, true, true, 0, toneOK, "The model comes back within tolerance", "6 control answers within tolerance."},
		{&RestoreLine{Level: "EQUIVALENT"}, false, true, true, 0, toneBad, "The last check of bringing the model back failed", "tell your IT department"},
		{&RestoreLine{Level: "FAIL"}, false, true, true, 5, toneBad, "The last check of bringing the model back failed", "tell your IT department"},
		{&RestoreLine{Stopped: true}, true, true, true, 0, toneInfo, "Bringing the model back is forbidden now", "the emergency stop is on"},
		{&RestoreLine{Stopped: true}, false, true, true, 0, toneWarn, lately, "It is lifted now. Press"},
		{&RestoreLine{Stopped: true}, false, true, false, 0, toneWarn, lately, "It is lifted now. Whoever"},
	} {
		is(func(lang string) CheckLine { return restoreLine(lang, c.last, c.stopped, c.read, c.can, c.first, 2000) }, c.tone, c.title, c.text)
	}

	const on, ready = "The emergency stop is on", "The emergency stop is ready"
	for _, c := range []struct {
		stop              console.StopState
		holder            string
		tone, title, text string
	}{
		{console.StopState{HolderPublicKeyHex: "a0", Serial: 3, Error: "it does not read"}, "Anna", toneBad, "The emergency stop cannot be read", "gives out nothing"},
		{console.StopState{Error: "it cannot be told whose it is"}, "", toneBad, "The emergency stop cannot be read", "gives out nothing"},
		{console.StopState{HolderPublicKeyHex: "a0", Error: "no such file"}, "Anna", toneBad, "There is no decision on the emergency stop", "Only Anna can let it give out again"},
		{console.StopState{HolderPublicKeyHex: "a0", Error: "no such file"}, "", toneBad, "There is no decision on the emergency stop", "who is not on this server's list, can let it give out again"},
		{console.StopState{HolderPublicKeyHex: "a0", StopAll: true}, "Anna", toneBad, on, "Only Anna can lift the stop."},
		{console.StopState{HolderPublicKeyHex: "a0", StopAll: true}, "", toneBad, on, "they are not on this server's list"},
		{console.StopState{HolderPublicKeyHex: "a0"}, "Anna", toneOK, ready, "The button belongs to: Anna."},
		{console.StopState{HolderPublicKeyHex: "a0"}, "", toneOK, ready, "someone who is not on this server's list"},
		{console.StopState{}, "", toneWarn, "Nobody holds the emergency stop", "The first person with full access receives it."},
	} {
		is(func(lang string) CheckLine { return stopLine(lang, c.stop, c.holder, time.Time{}) }, c.tone, c.title, c.text)
	}

	const damaged, whole = "The journal is damaged", "The journal is intact"
	for _, c := range []struct {
		err               error
		reading           bool
		first             int
		tone, title, text string
	}{
		{nil, false, 0, toneOK, whole, "Records checked on your computer: 7."},
		{nil, false, 1, toneOK, whole, "Older records on the server: 1."},
		{nil, true, 0, toneInfo, "The journal is being read", "Checked so far: 7."},
		{&shorterJournal{had: 9, has: 8}, true, 0, toneBad, damaged, "it had 9 and has 8"},
		{&console.BrokenJournalError{Index: 4}, true, 0, toneBad, damaged, "Record number 5"},
		{fmt.Errorf("%w: a reason", errNotNoted), false, 0, toneWarn, "The journal was checked, and that was not saved", ""},
		{fmt.Errorf("%w: a reason", errNotNamed), false, 0, toneWarn, "The journal and the chip's answer do not agree", ""},
		{errors.New("EOF"), false, 0, toneWarn, "The journal could not be read just now", ""},
	} {
		is(func(lang string) CheckLine { return journalLine(lang, c.err, c.reading, c.first, 7) }, c.tone, c.title, c.text)
	}
	require.Contains(t, journalLine("ru", &shorterJournal{had: 9, has: 8}, false, 0, 7).Text, "было 9, стало 8")
	for first, older := range []bool{false, true} {
		require.Equal(t, older, strings.Contains(journalLine("en", nil, false, first, 7).Text, "Older records"), first)
	}
}

// ofJob is a record of a job, as the server makes it: some name the request,
// some the session, and some both.
func ofJob(kind audit_event.Kind, job string, at time.Time, payload string) audit_event.AuditEvent {
	e := audit_event.AuditEvent{Kind: kind, OccurredAt: at, Payload: []byte(payload)}
	if kind != audit_event.KindValidationDimension && kind != audit_event.KindIncidentTerminated {
		e.RequestID = ids.RequestID("req-" + job)
	}
	if kind != audit_event.KindRequestReceived && kind != audit_event.KindTrustEvaluated {
		e.SessionID = ids.SessionID("ses-" + job)
	}
	return e
}

// aRestore is what the journal has of a restore check that went well.
func aRestore(level string) []audit_event.AuditEvent {
	at := time.Now().Add(-time.Hour)
	return []audit_event.AuditEvent{
		ofJob(audit_event.KindRequestReceived, "1", at, `{}`),
		ofJob(audit_event.KindValidationDimension, "1", at, `{"detail":{"level":"`+level+`","fixtures":6}}`),
		ofJob(audit_event.KindReleaseDecided, "1", at.Add(8*time.Second), `{"release":true}`),
	}
}

// A restore's result is read from the journal: from the request to the
// decision, whatever ran beside it, and nothing is told that was not read.
func TestLastRestore(t *testing.T) {
	at := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	after := func(seconds int) time.Time { return at.Add(time.Duration(seconds) * time.Second) }
	asked := func(job string, s int) audit_event.AuditEvent {
		return ofJob(audit_event.KindRequestReceived, job, after(s), `{}`)
	}
	compared := func(job string, s int, level string, fixtures int) audit_event.AuditEvent {
		return ofJob(audit_event.KindValidationDimension, job, after(s), fmt.Sprintf(`{"detail":{"level":%q,"fixtures":%d}}`, level, fixtures))
	}
	decided := func(job string, s int, released bool) audit_event.AuditEvent {
		return ofJob(audit_event.KindReleaseDecided, job, after(s), fmt.Sprintf(`{"release":%t}`, released))
	}
	refused := func(job string, s int, reason string) audit_event.AuditEvent {
		return ofJob(audit_event.KindTrustEvaluated, job, after(s), fmt.Sprintf(`{"outcome":"deny","reason":%q}`, reason))
	}
	// A peer refused at its handshake is no restore that failed.
	handshake := audit_event.AuditEvent{Kind: audit_event.KindTrustEvaluated, OccurredAt: after(60), Payload: []byte(`{"outcome":"deny"}`)}
	stopped := audit_event.AuditEvent{Kind: audit_event.KindTrustEvaluated, OccurredAt: after(2), Payload: fmt.Appendf(nil, `{"outcome":"deny","reason":%q}`, trust.ReasonOperatorStop)}
	many := make([]audit_event.AuditEvent, 200)
	for i := range many {
		many[i] = audit_event.AuditEvent{Kind: audit_event.KindConsoleAction, OccurredAt: after(5), Payload: []byte(`{}`)}
	}

	type journal = []audit_event.AuditEvent
	well := journal{asked("a", 0), compared("a", 5, "EXACT", 6), decided("a", 8, true)}
	exact := &RestoreLine{At: after(8), OK: true, Seconds: 8, Level: "EXACT", Matched: 6}
	for name, c := range map[string]struct {
		events journal
		is     *RestoreLine
	}{
		"no record":                      {nil, nil},
		"none finished":                  {journal{asked("a", 0), compared("a", 5, "EXACT", 6)}, nil},
		"one that went well":             {well, exact},
		"and a peer refused since":       {append(slices.Clone(well), handshake), exact},
		"refused by the stop":            {append(slices.Clone(well), asked("b", 60), refused("b", 61, trust.ReasonOperatorStop), decided("b", 61, false)), &RestoreLine{At: after(61), Seconds: 1, Stopped: true}},
		"refused for another reason":     {append(slices.Clone(well), asked("b", 60), refused("b", 61, "trust.other"), decided("b", 61, false)), &RestoreLine{At: after(61), Seconds: 1}},
		"another refused by the stop":    {journal{asked("b", 0), asked("a", 1), refused("b", 2, trust.ReasonOperatorStop), decided("a", 3, false)}, &RestoreLine{At: after(3), Seconds: 2}},
		"no match":                       {journal{asked("a", 0), compared("a", 5, "FAIL", 0), decided("a", 8, false)}, &RestoreLine{At: after(8), Seconds: 8, Level: "FAIL"}},
		"a match that was not released":  {journal{asked("a", 0), compared("a", 5, "EXACT", 6), decided("a", 8, false)}, &RestoreLine{At: after(8), Seconds: 8, Level: "EXACT", Matched: 6}},
		"no match, and released":         {journal{asked("a", 0), compared("a", 5, "FAIL", 0), decided("a", 8, true)}, &RestoreLine{At: after(8), Seconds: 8, Level: "FAIL"}},
		"ended for a danger":             {journal{asked("a", 0), ofJob(audit_event.KindIncidentTerminated, "a", after(4), `{}`)}, &RestoreLine{At: after(4)}},
		"beside a peer that was stopped": {journal{asked("a", 0), stopped, ofJob(audit_event.KindIncidentTerminated, "a", after(4), `{}`)}, &RestoreLine{At: after(4)}},
		"another level of its session":   {slices.Insert(slices.Clone(well), 1, ofJob(audit_event.KindSessionIssued, "a", after(1), `{"detail":{"level":"FAIL"}}`)), exact},
		"a comparison with no level":     {slices.Insert(slices.Clone(well), 1, ofJob(audit_event.KindValidationDimension, "a", after(1), `{"detail":{}}`)), exact},
		"two at once":                    {journal{asked("a", 0), asked("b", 1), compared("b", 3, "EXACT", 6), compared("a", 4, "EQUIVALENT", 5), decided("b", 5, true), decided("a", 9, true)}, &RestoreLine{At: after(9), OK: true, Seconds: 9, Level: "EQUIVALENT", Matched: 5}},
		"one beside it did not match":    {journal{asked("a", 0), asked("b", 1), compared("a", 3, "EXACT", 6), compared("b", 4, "FAIL", 0), decided("b", 5, false), decided("a", 8, true)}, exact},
		"much between its records":       {slices.Concat(well[:1], many, well[1:]), exact},
		"its request was not read":       {well[1:], &RestoreLine{At: after(8), OK: true, Level: "EXACT", Matched: 6}},
		"its comparison was not read":    {well[2:], nil},
		"of a failed one only the end":   {journal{decided("a", 8, false)}, &RestoreLine{At: after(8)}},
	} {
		require.Equal(t, c.is, lastRestore(c.events), name)
	}
}

// The page does nothing for anyone but the browser that was given the token, under
// the address it was given.
func TestWebGuard(t *testing.T) {
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	const addr, token = "127.0.0.1:1234", "secret-token"
	h := newWeb(a, token, addr).handler()
	serve := func(method, target, host string, set func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader("{}"))
		req.Host = host
		if set != nil {
			set(req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	withToken := func(r *http.Request) { r.Header.Set(tokenHeader, token) }

	require.Equal(t, http.StatusForbidden, serve("GET", "/", "evil.example:1234", withToken).Code, "a name that resolves here")
	require.Equal(t, http.StatusForbidden, serve("GET", "/api/servers", "evil.example:1234", withToken).Code)

	rec := serve("GET", "/", addr, nil)
	require.Equal(t, http.StatusOK, rec.Code, "the page itself holds nothing")
	require.Contains(t, rec.Body.String(), "Vault Genome")
	require.Empty(t, rec.Result().Cookies(), "no cookie: nothing a browser sends by itself")

	const none = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	require.Equal(t, none, serve("GET", "/api/ping", addr, withToken).Header().Get("Content-Security-Policy"))
	for at, html := range map[string][]byte{"/": fleetHTML, "/servers": indexHTML} {
		scripts := regexp.MustCompile(`(?s)<script[^>]*>(.*?)</script`).FindAllSubmatch(html, -1)
		require.Len(t, scripts, 1, at)
		require.NotRegexp(t, `<[^>]*\son\w+=`, string(html), "%s: a script in an attribute would not run", at)
		own := sha256.Sum256(scripts[0][1])
		require.Equal(t, none+"; script-src 'sha256-"+base64.StdEncoding.EncodeToString(own[:])+"'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:",
			serve("GET", at, addr, nil).Header().Get("Content-Security-Policy"), "%s runs its own script and no other", at)
	}

	require.Equal(t, http.StatusForbidden, serve("GET", "/api/servers", addr, nil).Code)
	require.Equal(t, http.StatusForbidden, serve("GET", "/api/servers", addr, func(r *http.Request) { r.Header.Set(tokenHeader, "wrong") }).Code)
	require.Equal(t, http.StatusOK, serve("GET", "/api/servers", addr, withToken).Code)
	require.Equal(t, http.StatusOK, serve("GET", "/api/ping", addr, withToken).Code)
	require.Equal(t, http.StatusForbidden, serve("POST", "/api/check", addr, nil).Code, "a form from another site has no token")
	require.Equal(t, http.StatusUnprocessableEntity, serve("POST", "/api/check", addr, withToken).Code, "no server yet")
}

// A request that no page of this program makes orders nothing and asks no
// server for anything. What was read of it before it did not read is no order
// either.
func TestARequestThatDoesNotRead(t *testing.T) {
	t.Parallel()
	p, s, _ := scripted(t, t.TempDir(), false)
	var servers []TargetLine
	code, body := p.do(http.MethodGet, "/api/servers", "", &servers)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []TargetLine{{ID: s.id, Label: "Bank 1"}}, servers)

	s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Errorf("the server is asked: %s", r.URL.Path)
		return nil, errCutOff
	})
	for at, partly := range map[string]string{
		"/api/stop": `{"stop": true, "reason": 7}`, "/api/fleet/stop": `{"stop": 7}`, "/api/invite": `{"role": "owner", "name": 7}`, "/api/remove": `{"public_key_hex": 7}`,
	} {
		for _, asks := range []string{"", "stop", `{"stop"`, partly} {
			code, body := p.do(http.MethodPost, at, asks, nil)
			require.Equal(t, http.StatusUnprocessableEntity, code, at)
			require.Contains(t, body, "This page is of another version of the program", at+" "+asks)
		}
	}
	require.Nil(t, p.act("en", s.id, actStop))
}

// What a page brings is read up to 64 KiB, and no page brings more.
func TestAsked_HowMuchIsRead(t *testing.T) {
	t.Parallel()
	brings := func(long int) (o order, err error) {
		const begins, ends = `{"stop": true`, `}`
		body := begins + strings.Repeat(" ", long-len(begins)-len(ends)) + ends
		err = asked(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), &o)
		return o, err
	}
	o, err := brings(65_536)
	require.NoError(t, err)
	require.True(t, *o.Stop)
	_, err = brings(65_537)
	saysFirst(t, err, errAsked)
}

// A person's key is made once and kept.
func TestAppKeepsItsKey(t *testing.T) {
	dir := t.TempDir()
	a, err := newApp(dir)
	require.NoError(t, err)
	b, err := newApp(dir)
	require.NoError(t, err)
	require.Equal(t, a.publicKeyHex(), b.publicKeyHex())
}

// codesAt is every code that a server's console refuses with, as its source
// has them.
func codesAt(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("../sagvd/*.go")
	require.NoError(t, err)
	given := regexp.MustCompile(`(?:consoleError|fault)\(w, [\w.]+, "([a-z_]+)"|(?:moveRefused|stopRefused)[({](?:http\.\w+, )?"([a-z_]+)"|\bcode: "([a-z_]+)"`)
	codes := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range given.FindAllStringSubmatch(string(raw), -1) {
			codes[m[1]+m[2]+m[3]] = true
		}
	}
	require.Greater(t, len(codes), 40)
	return codes
}

// What a server refuses is said in words of this page's own, whatever it was
// asked for. Beside the console's codes there are those a restore check is
// refused with before it is a job.
func TestRefusedText(t *testing.T) {
	codes := codesAt(t)
	// What the server that hands a model over hears from the one that takes it:
	// a person is told that the move did not happen.
	for _, between := range []string{"name_invalid", "hash_required", "hash_mismatch", "not_received", "not_written"} {
		require.True(t, codes[between], between)
		delete(codes, between)
	}
	for _, code := range []string{"queue_full", "genome_not_found", "genome_invalid", "genome_key_invalid", "genome_too_large", "bundle_dir_unavailable"} {
		codes[code] = true
	}
	for code := range codes {
		refused := &apiError{Status: http.StatusConflict, ErrorBody: console.ErrorBody{Code: code, Message: "in the server's words"}}
		ru, en := plainError("ru", refused), plainError("en", refused)
		require.NotContains(t, en, refused.Message, code)
		require.NotEqual(t, ru, en, code)
		noJargon(t, code, ru)
		noJargon(t, code, en)
	}
	// One of a later release is told as the server words it.
	require.Equal(t, "The server refused: because", plainError("en", &apiError{Status: 409, ErrorBody: console.ErrorBody{Code: "new_code", Message: "because"}}))
	// The same code of two meanings.
	gone := &apiError{Status: http.StatusNotFound, ErrorBody: console.ErrorBody{Code: "not_listed"}}
	require.Contains(t, plainError("en", gone), "This person")
	gone.Status = http.StatusForbidden
	require.Contains(t, plainError("en", gone), "You no longer have access")
}

// Whatever this program itself has to tell is told in words of the page's own:
// every error it names is here, or ends the program and is told in a terminal.
func TestPlainErrors(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	named := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range regexp.MustCompile(`(?m)^(?:var|\t)\s*(err[A-Z]\w*)\s*= (?:errors\.New|fmt\.Errorf)`).FindAllStringSubmatch(string(raw), -1) {
			named[m[1]] = true
		}
	}
	for _, end := range []string{"errOnItsWay", "errMoveCut", "errStopCut"} {
		require.True(t, named[end], end)
		delete(named, end)
	}
	for name, err := range map[string]error{
		"errNoFleet": errNoFleet, "errAnotherFleet": errAnotherFleet, "errOlderPass": errOlderPass, "errNotOperator": errNotOperator, "errTooFewToLift": errTooFewToLift,
		"errNoServer": errNoServer, "errSameServer": errSameServer, "errNotKept": errNotKept, "errEnding": errEnding,
		"errAsked": errAsked, "errNeither": errNeither,
		"errNotHolder": errNotHolder, "errStopChanged": errStopChanged, "errNoList": errNoList, "errOtherName": errOtherName,
		"errMoveUnheard": errMoveUnheard, "errMoveUnrecorded": errMoveUnrecorded, "errNoWorker": errNoWorker,
		"errNotNoted": errNotNoted, "errSegmentClosed": errSegmentClosed, "errNotNamed": errNotNamed,
		"errUnfit": errUnfit, "errOldStands": errOldStands, "errUnsaid": errUnsaid, "errStopsUnread": errStopsUnread, "errTooMany": errTooMany,
		"the chip's maker": tee.ErrUnreachable, "not a pass": console.ErrNotAPass,
		"a file": &os.PathError{Op: "open", Path: "x", Err: os.ErrPermission}, "a file's name": &os.LinkError{Op: "rename", Err: os.ErrExist},
	} {
		delete(named, name)
		en, ru := plainError("en", err), plainError("ru", err)
		require.NotContains(t, en, err.Error())
		require.NotContains(t, en, "failed the check", "it is said as what it is")
		require.NotEqual(t, en, ru)
		noJargon(t, "en", en)
		noJargon(t, "ru", ru)
		beside := fmt.Errorf("%w: %w", err, errors.New("a reason"))
		require.Equal(t, en, plainError("en", beside), name)
		require.Equal(t, ru, plainError("ru", beside), name)
	}
	require.Empty(t, named, "errors that a person would be told in no words of their own")

	require.Contains(t, plainError("en", &console.BrokenJournalError{Index: 4}), "number 5")
	require.Contains(t, plainError("ru", &console.BrokenJournalError{Index: 4}), "номер 5 ")
	require.Contains(t, plainError("en", &shorterJournal{had: 2, has: 1}), "Records are missing")
	require.Contains(t, plainError("ru", console.ErrNotAPass), ".vgpass")
	require.Contains(t, plainError("ru", errString("tls: failed to verify certificate")), "не тот сервер")
	require.Contains(t, plainError("en", errString("dial tcp: connection refused")), "does not answer")
	require.Contains(t, plainError("en", errString("anything else")), "failed the check")

	// Of two servers it is said which one it is.
	_, s := aServer(t, tee.ProviderAWSSEVSNP, func(*App, *known) {})
	require.Equal(t, "Bank 1: "+plainError("en", errNotHolder), plainError("en", s.says(errNotHolder)))
	require.ErrorIs(t, s.says(errNotHolder), errNotHolder)
	// A server that could not record a move may have made it.
	unrecorded := fmt.Errorf("%w: %w", errMoveUnrecorded, &apiError{Status: 503, ErrorBody: console.ErrorBody{Code: "audit_unavailable"}})
	require.Equal(t, plainError("en", errMoveUnrecorded), plainError("en", unrecorded))
}

// What came of an order is said as it was: a stop that nobody took is not
// told as one, and a model that arrived is not told as lost.
func TestWhatAnOrderCameTo(t *testing.T) {
	why := inBoth(func(lang string) string { return tr(lang, "Причина.", "The reason.") })
	reads := func(is func(lang string) (string, string), title, text string) {
		t.Helper()
		ruTitle, ruText := is("ru")
		enTitle, enText := is("en")
		require.Contains(t, enTitle, title)
		require.Contains(t, enText, text)
		require.NotEqual(t, ruTitle, enTitle)
		for _, said := range []string{ruTitle, ruText, enTitle, enText} {
			noJargon(t, title, said)
		}
	}
	for _, c := range []struct {
		stop, lift, text string
		order            stopOrder
	}{
		{"Switching the stop on", "Lifting the stop", "", stopOrder{}},
		{"Switching the stop on", "Lifting the stop", "again and again until it answers", stopOrder{silent: true}},
		{"The stop is on, and the server has not saved it", "The stop is lifted, and the server has not saved that", "The reason.", stopOrder{over: true, Ended: endedNotKept, Why: why}},
		{"The server did not answer the stop", "The server did not answer the lifting", "The reason. The check shows whether", stopOrder{over: true, Ended: endedUnknown, Why: why}},
		{"The stop was NOT switched on", "The stop was NOT lifted", "The reason.", stopOrder{over: true, Ended: endedRefused, Why: why}},
	} {
		for _, stop := range []bool{true, false} {
			o := c.order
			o.Stop = stop
			title := c.lift
			if stop {
				title = c.stop
			}
			reads(func(lang string) (string, string) { return stopText(lang, "Bank 1", &o) }, title, c.text)
			said, _ := stopText("en", "Bank 1", &o)
			require.True(t, strings.HasSuffix(said, ": Bank 1"), "of which server: "+said)
		}
	}

	job := func(status, state, level string) *console.JobSummary {
		return &console.JobSummary{Status: status, State: state, GateLevel: level}
	}
	stopped := &console.JobSummary{Status: "failed", ErrorMessage: "operator stop in force (revocation serial 2): drill"}
	stoppedSince := &console.JobSummary{Status: "failed", ErrorCode: trust.ReasonOperatorStop}
	for _, c := range []struct {
		title, text string
		step        int
		move        modelMove
		stopped     bool
	}{
		{"The model is moving", "being handed to the new server", 1, modelMove{}, false},
		{"The model is moving", "its check begins", 2, modelMove{Arrived: true}, false},
		{"The model is moving", "waiting for a worker server", 2, modelMove{Arrived: true, Check: job("queued", "unstarted", "")}, false},
		{"The model is moving", "being restored on the worker server", 4, modelMove{Arrived: true, Check: job("running", "return", "")}, false},
		{"The model is moving", "written to the journal", 6, modelMove{Arrived: true, Check: job("running", "audit", "")}, false},
		{"The move was cut off", "The new server's journal shows whether the model arrived", 6, modelMove{Over: true, Lost: true}, false},
		{"The model is on the new server, and was not checked there", "Open the new server and test", 6, modelMove{Over: true, Lost: true, Arrived: true}, false},
		{"The move did not finish", "The reason.", 6, modelMove{Over: true, Failed: why}, false},
		{"The model is on the new server, and was not checked there", "The reason.", 6, modelMove{Over: true, Arrived: true, Failed: why}, false},
		{"The model was handed over, and did not come back on the new server", "The model did not come back", 6, modelMove{Over: true, Arrived: true, Check: job("failed", "validation", "FAIL")}, false},
		{"The model was handed over, and did not come back on the new server", "the emergency stop is on", 6, modelMove{Over: true, Arrived: true, Check: stopped}, false},
		{"The model was handed over, and did not come back on the new server", "the emergency stop is on", 6, modelMove{Over: true, Arrived: true, Check: stoppedSince}, false},
		{"The model has moved", "exactly the same. Two steps remain", 6, modelMove{Over: true, Arrived: true, Check: job("succeeded", "terminated", "EXACT")}, false},
		{"The model has moved", "within tolerance. The old server is stopped. One step remains", 6, modelMove{Over: true, Arrived: true, Check: job("succeeded", "terminated", "EQUIVALENT")}, true},
		{"The model has moved", "could not write to its journal that the model arrived", 6, modelMove{Over: true, Arrived: true, NotRecorded: true, Check: job("succeeded", "terminated", "EXACT")}, false},
	} {
		m := c.move
		m.ToLabel = "Bank 2"
		reads(func(lang string) (string, string) {
			title, text, step := moveText(lang, "Bank 1", &m, c.stopped)
			require.Equal(t, c.step, step)
			if !m.NotRecorded {
				require.NotContains(t, text, tr(lang, "не смог записать", "could not write"))
			}
			require.True(t, strings.HasSuffix(title, ": Bank 1 → Bank 2"), title)
			return title, text
		}, c.title, c.text)
	}
}

// What the old server could not record is told once the move is over.
func TestWhatIsToldAtTheEndOfAMove(t *testing.T) {
	m := &modelMove{Arrived: true, NotRecorded: true, Check: &console.JobSummary{Status: "succeeded"}}
	_, goesOn, _ := moveText("en", "Bank 1", m, false)
	m.Over = true
	_, over, _ := moveText("en", "Bank 1", m, false)
	require.NotContains(t, goesOn, "could not write")
	require.Contains(t, over, "could not write")
}

type errString string

func (e errString) Error() string { return string(e) }

// A daemon that dies between two requests leaves the console holding a
// connection the kernel has already closed. What the next request hears
// depends on the instant — refused, reset, the end of the stream — and
// whichever it is, the page says the server does not answer: a daemon that
// is gone is not a server whose answer failed its check.
func TestAGoneServerIsSaidToBeGone(t *testing.T) {
	deaths := map[string]func(net.Conn){
		"the connection closed": func(c net.Conn) { _ = c.Close() },
		"the connection reset": func(c net.Conn) {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		},
	}
	for name, die := range deaths {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 {
					_, _ = io.WriteString(w, "{}")
					return
				}
				// The request arrived; nobody answers it.
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					die(c)
				}
			}))
			defer srv.Close()
			s := &server{base: srv.URL, client: srv.Client()}
			check := func() error { return s.call(context.Background(), http.MethodPost, "/", []byte("{}"), nil) }
			require.NoError(t, check(), "the first request is answered and the connection kept")
			err := check()
			var unanswered *noAnswer
			require.ErrorAs(t, err, &unanswered, "the second request, on the kept connection, hears no answer")
			require.Contains(t, plainError("ru", err), "не отвечает", "%v", err)
			require.Contains(t, plainError("en", err), "does not answer", "%v", err)
		})
	}

	// A listener that is not there at all.
	gone := httptest.NewServer(http.NotFoundHandler())
	s := &server{base: gone.URL, client: gone.Client()}
	gone.Close()
	err := s.call(context.Background(), http.MethodPost, "/", []byte("{}"), nil)
	require.Contains(t, plainError("en", err), "does not answer", "%v", err)

	// What answered, and wrongly, is still a failed check.
	wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "not what was asked") }))
	defer wrong.Close()
	s = &server{base: wrong.URL, client: wrong.Client()}
	var out console.CheckResponse
	err = s.call(context.Background(), http.MethodPost, "/", []byte("{}"), &out)
	require.Error(t, err)
	require.Contains(t, plainError("en", err), "failed the check", "%v", err)
}

// A console opened again finds the one already running, by asking it, and a
// stale address left behind is no reason to believe anything.
func TestAlreadyRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "running.url")
	_, ok := alreadyRunning(path)
	require.False(t, ok, "no file")

	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	srv := httptest.NewServer(nil)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Config.Handler = newWeb(a, "tk", addr).handler()
	require.NoError(t, os.WriteFile(path, []byte(srv.URL+"/#t=tk"), 0o600))
	url, ok := alreadyRunning(path)
	require.True(t, ok)
	require.Equal(t, srv.URL+"/#t=tk", url)

	require.NoError(t, os.WriteFile(path, []byte(srv.URL+"/#t=wrong"), 0o600))
	_, ok = alreadyRunning(path)
	require.False(t, ok, "another console's address")

	require.NoError(t, os.WriteFile(path, []byte("http://127.0.0.1:1/#t=tk"), 0o600))
	_, ok = alreadyRunning(path)
	require.False(t, ok, "nothing answers")

	require.NoError(t, os.WriteFile(path, []byte("https://evil.example/#t=tk"), 0o600))
	_, ok = alreadyRunning(path)
	require.False(t, ok, "a console is on this computer or nowhere")
	require.NoError(t, os.WriteFile(path, []byte("not an address"), 0o600))
	_, ok = alreadyRunning(path)
	require.False(t, ok)
}

// An order for a person's move names only what the listener allows.
func TestPeerName(t *testing.T) {
	require.Equal(t, "AWS Ohio kit (server)", peerName("AWS Ohio, kit"))
	require.Equal(t, "Server (server)", peerName("!!!"))
	long := peerName(strings.Repeat("a", 200))
	require.LessOrEqual(t, len(long), 64)
}
