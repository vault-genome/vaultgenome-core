// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build look

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// TestLook has a picture taken of each screen a person meets, in the
// application of this system (VG_APP) and with a fleet of five servers that
// has moved once: VG_SHOT takes one into the file it is given, VG_NIGHT turns
// the desktop dark, and the pictures go to VG_LOOK. Of a trial branch alone.
func TestLook(t *testing.T) {
	app, out, shot := os.Getenv("VG_APP"), os.Getenv("VG_LOOK"), strings.Fields(os.Getenv("VG_SHOT"))
	require.NotEmpty(t, app)
	require.NotEmpty(t, out)
	require.NotEmpty(t, shot)

	servers := []string{"europe-west4", "us-east-2", "westeurope", "us-central1", "europe-west3"}
	ring := fleettest.NewRing(t, len(servers), func(p *failover.Policy) {
		for i, place := range servers {
			p.Fleet.Servers[i].Place = place
		}
		for i, place := range []string{"europe-west4", "us-east-2", "westeurope"} {
			p.Custody.Custodians[i].Place = place
		}
	})
	c := &custody{t: t, ring: ring}
	list, gone := ring.StopList(1, false, time.Now().Add(-time.Hour)), false
	for _, m := range ring.Custody {
		k := &keeper{Machine: m, custody: c, policy: ring.Policy, list: list, codes: map[string]console.Person{}, codesFor: 72 * time.Hour, asked: map[string]int{}}
		k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
			at := time.Now()
			var seen *failover.RingSeen
			if k.Index != 0 {
				seen = ring.Seen(at, at.Add(-48*time.Minute), 1, 3)
				if gone {
					seen.Servers[1] = failover.ServerSeen{Server: 2, Failed: "statement", AskedAt: at.Add(-2 * time.Minute).UTC()}
				}
				var newest revocation.List
				for _, other := range c.machines[:3] {
					if l := c.read(other.list); l.Serial > newest.Serial {
						newest = l
					}
				}
				seen.HeardAt = at.UTC()
				seen.Heartbeat = ring.Heartbeat(3, seen.Turn, uint64(at.Unix()), at, func(h *sentinel.Heartbeat) {
					if h.StopSerial = newest.Serial; newest.StopAll {
						h.Status, h.Halt = sentinel.StatusStopped, &sentinel.Halt{Reason: sentinel.HaltOperator}
					}
				})
			}
			v, err := failover.SignFleetView(k.policy, seen, failover.StopSeen{List: k.list}, ask, at, k.Custodian, k.Sign)
			require.NoError(t, err)
			raw, err := failover.EncodeFleetView(v)
			require.NoError(t, err)
			return raw
		})
		k.listens(k.certificate(m))
		c.machines = append(c.machines, k)
	}

	home, err := os.MkdirTemp("", "look") // which stays: the program is in it still when the window is gone
	require.NoError(t, err)
	pass := filepath.Join(t.TempDir(), "fleet.vgpass")
	require.Len(t, ring.Operator.Seed(), ed25519.SeedSize)
	require.NoError(t, os.WriteFile(filepath.Join(home, "identity.seed"), ring.Operator.Seed(), 0o600))
	require.NoError(t, os.WriteFile(pass, c.pass("Anna"), 0o600))
	// Not the test's own output: the program holds it for a while after its
	// window is gone, and go test waits for whoever does.
	heard, err := os.Create(filepath.Join(home, "heard.txt"))
	require.NoError(t, err)
	t.Cleanup(func() {
		raw, _ := os.ReadFile(heard.Name())
		t.Logf("the application said:\n%s", raw[max(0, len(raw)-4096):])
	})
	runs := func(args ...string) *exec.Cmd {
		cmd := exec.Command(app, append([]string{"--data-dir", home}, args...)...)
		cmd.Stdout, cmd.Stderr = heard, heard
		require.NoError(t, cmd.Start())
		go func() { _ = cmd.Wait() }()
		return cmd
	}
	// asks the program that runs there, as its page does.
	asks := func(method, path, body string, out any) error {
		raw, err := os.ReadFile(filepath.Join(home, "running.url"))
		if err != nil {
			return err
		}
		base, token, _ := strings.Cut(strings.TrimSpace(string(raw)), "/#t=")
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("X-VG-Token", token)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		said, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		t.Logf("%s %s: %s", method, path, said[:min(len(said), 60)])
		return json.Unmarshal(said, out)
	}
	becomes := func(state console.FleetState) {
		t.Helper()
		require.Eventually(t, func() bool {
			var shown struct{ State console.FleetState }
			return asks(http.MethodGet, "/api/fleet", "", &shown) == nil && shown.State == state
		}, time.Minute, time.Second, "the fleet is %s", state)
	}
	pictured := func(name string) {
		t.Helper()
		time.Sleep(3 * time.Second) // what moves on the page has come to rest
		said, err := exec.Command(shot[0], append(shot[1:], filepath.Join(out, name+".png"))...).CombinedOutput()
		require.NoError(t, err, "%s", said)
	}
	var done any

	window := runs()
	t.Cleanup(func() { _ = window.Process.Kill() })
	require.Eventually(t, func() bool { return asks(http.MethodGet, "/api/ping", "", &done) == nil }, time.Minute, time.Second, "it runs")
	pictured("1-open-your-pass")
	runs(pass)
	becomes(console.FleetRunning)
	pictured("2-running")
	c.does(func() { gone = true; c.machines[2].instead = hangs })
	time.Sleep(12 * time.Second)
	pictured("3-a-server-and-a-custodian-silent")
	require.NoError(t, asks(http.MethodPost, "/api/fleet/stop", `{"stop":true}`, &done))
	becomes(console.FleetStopped)
	pictured("4-stopped")
	if night := strings.Fields(os.Getenv("VG_NIGHT")); len(night) > 0 {
		said, err := exec.Command(night[0], night[1:]...).CombinedOutput()
		require.NoError(t, err, "%s", said)
		pictured("5-stopped-by-night")
		require.NoError(t, asks(http.MethodPost, "/api/fleet/stop", `{"stop":false}`, &done))
		becomes(console.FleetRunning)
		pictured("6-running-by-night")
	}

	// What a person sees where the program is gone before the window has its
	// page, and once it is run again.
	_ = window.Process.Kill()
	time.Sleep(2 * time.Second) // the next one is a window of its own only once this one is gone
	home, err = os.MkdirTemp("", "look")
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	asked := make(chan struct{})
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { _ = ln.Close(); close(asked) }))
	}()
	require.NoError(t, os.WriteFile(filepath.Join(home, "running.url"), []byte("http://"+ln.Addr().String()+"/#t=gone"), 0o600))
	window = runs()
	<-asked
	pictured("7-no-program-yet-by-night")
	require.Eventually(t, func() bool { return asks(http.MethodGet, "/api/ping", "", &done) == nil }, time.Minute, time.Second, "it runs")
	pictured("8-open-your-pass-by-night")
}
