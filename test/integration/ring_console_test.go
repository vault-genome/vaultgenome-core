//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fleetConsole is the console of a fleet as the operator has it on their own
// computer (ADR 0046): the built vgconsole, with the operator's key in its
// directory and the pass of the fleet, asked what it answers its page.
type fleetConsole struct {
	at, token string
	run       *proc
	// said are the states the screen went through while the test looked, each
	// with when it was first seen.
	said []string
	last string
}

// fleetShown is what the program tells its page of the fleet, as far as a
// test reads it.
type fleetShown struct {
	CanStop bool   `json:"can_stop"`
	State   string `json:"state"`
	Primary uint32 `json:"primary"`
	StopAll bool   `json:"stop_all"`
	Under   uint64 `json:"under"`
	Last    *struct {
		From    uint32  `json:"from"`
		To      uint32  `json:"to"`
		Running float64 `json:"running"`
	} `json:"last"`
}

// openConsole makes the fleet's pass from the policy the operator signed, as
// the operator does, and starts the program with it and with the operator's
// key. The rig's custodians answer consoles (ringOptions.consoles).
func (r *ringRig) openConsole(t *testing.T) *fleetConsole {
	t.Helper()
	dir := t.TempDir()
	pass := filepath.Join(dir, "fleet.vgpass")
	args := []string{"console", "fleet-pass", "--policy", r.policy, "--pubkey", r.x.operatorPEM, "--kid", "operator-1", "--out", pass}
	for _, c := range r.custodians {
		args = append(args, "--at", c.kid+"="+c.console)
	}
	acpctl(t, args...)
	seed, err := os.ReadFile(r.x.operatorSeed)
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "console")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSecret(t, filepath.Join(data, "identity.seed"), seed)
	c := &fleetConsole{run: startProc(t, "vgconsole", bins.console, "--data-dir", data, "--no-open", pass)}
	waitFor(t, startupTimeout, "the operator's console to answer on this computer", func() bool {
		raw, err := os.ReadFile(filepath.Join(data, "running.url"))
		if err != nil {
			return false
		}
		at, token, ok := strings.Cut(strings.TrimSpace(string(raw)), "/#t=")
		c.at, c.token = at, token
		return ok
	})
	return c
}

// ask asks the program as its page does, and returns what it answers.
func (c *fleetConsole) ask(t *testing.T, method, path string, body any) fleetShown {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, c.at+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-VG-Token", c.token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the operator's console: %v\n%s", err, c.run.log.String())
	}
	defer func() { _ = res.Body.Close() }()
	var shown fleetShown
	if err := json.NewDecoder(res.Body).Decode(&shown); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("the operator's console answered %s %s with %s: %v", method, path, res.Status, err)
	}
	return shown
}

// look is one look at the screen; a state it was not in before is noted.
func (c *fleetConsole) look(t *testing.T) fleetShown {
	t.Helper()
	s := c.ask(t, http.MethodGet, "/api/fleet", nil)
	if s.State != c.last {
		c.last = s.State
		c.said = append(c.said, fmt.Sprintf("%s at %s", s.State, time.Now().UTC().Format("15:04:05.0")))
	}
	return s
}

// press presses "Stop everything", or "Resume".
func (c *fleetConsole) press(t *testing.T, stop bool) {
	t.Helper()
	c.ask(t, http.MethodPost, "/api/fleet/stop", map[string]any{"stop": stop})
}

// passes looks until the screen says state, and fails when it says anything
// but state and the states it may go through on the way there.
func (c *fleetConsole) passes(t *testing.T, within time.Duration, state string, through ...string) fleetShown {
	t.Helper()
	var s fleetShown
	waitFor(t, within, "the operator's screen to say "+state, func() bool {
		s = c.look(t)
		if s.State != state && !slices.Contains(through, s.State) {
			t.Fatalf("the operator's screen says %q on its way to %q; it went through: %s", s.State, state, strings.Join(c.said, ", "))
		}
		return s.State == state
	})
	return s
}

// pressed are the stops and the lifts a person brought the custodian at its
// console, as its log has them, in their order.
func (c *custodianHost) pressed(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, e := range c.auditEvents(t) {
		var p struct {
			Action string `json:"action"`
			Person string `json:"person"`
			Serial uint64 `json:"serial"`
		}
		if e.Kind == "CONSOLE_ACTION" && json.Unmarshal(e.Payload, &p) == nil && strings.HasPrefix(p.Action, "stop_") {
			out = append(out, fmt.Sprintf("%s %d %s", p.Action, p.Serial, p.Person))
		}
	}
	return out
}
