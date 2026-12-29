// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A server with a console, or a person's computer, on an earlier release beside
// this tree: scripts/upgrade_drill.sh, `make test-upgrade`. VG_EARLIER names the
// directory that release's programs are in; without it nothing of this is run.
func earlierPrograms(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("VG_EARLIER")
	if dir == "" {
		t.Skip("VG_EARLIER names no earlier release")
	}
	return dir
}

// goesOver ends the server's daemon and starts the one in bins in its place.
func (d *deployment) goesOver(t *testing.T, bins, whose string) {
	t.Helper()
	d.dies(t)
	d.bins = bins
	t.Logf("the server: %s sagvd", whose)
	d.start(t)
}

// A server with a console goes over to this release, back to the earlier one
// and over again, with its stop pressed and lifted on each side. The stop is
// lost nowhere, and where one release does not read what the other left nothing
// is released. Back with the console at work it goes as the page of upgrades has
// it (docs/operator/08_upgrading.md): the holder signs the next list by hand.
func TestEarlierRelease_AServerGoesOverAndBackWithItsStop(t *testing.T) {
	const theirs, ours = "the earlier release's", "this tree's"
	earlier := earlierPrograms(t)
	d := startDeploymentOf(t, earlier, false)
	anna, boris := newPage(t), newPage(t)
	for _, p := range []struct {
		*page
		name string
	}{{anna, "Anna"}, {boris, "Boris"}} {
		_, err := p.app.Join(d.pass(t, p.name, console.RoleOwner))
		require.NoError(t, err)
	}
	var cfg struct {
		Stop struct {
			List string `json:"list_path"`
		} `json:"operator_stop"`
	}
	raw, err := os.ReadFile(filepath.Join(d.dir, "d", "sagvd.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &cfg))
	inPlace := func() []byte {
		raw, err := os.ReadFile(cfg.Stop.List)
		require.NoError(t, err)
		return raw
	}

	// releases has the server checked, and says whether it releases anything.
	releases := func(when string, want bool) {
		t.Helper()
		o := anna.overview("")
		require.Equal(t, want, o.Verdict != "stopped", "%s: %s", when, o.Headline)
		require.NotNil(t, lineTitled(o, "Журнал цел"), when)
	}
	// presses has the holder give an order, which is carried out, or is not.
	presses := func(when string, stop, carried bool) {
		t.Helper()
		anna.orders("", stop, "test")
		told := anna.act("en", anna.shown("").ServerID, actStop)
		require.Equal(t, carried, told == nil, "%s: %+v", when, told)
		if carried {
			require.Equal(t, stop, anna.shown("").Stopped, when)
			releases(when, !stop)
		}
	}
	// byHand has the holder sign the next list with the command, under the key
	// ID the configuration names, and puts it in place.
	byHand := func(more ...string) {
		t.Helper()
		var l revocation.List
		require.NoError(t, json.Unmarshal(inPlace(), &l))
		run(t, filepath.Join(binaries(t), "acpctl"), append([]string{"stop", "issue", "--key", filepath.Join(anna.app.dir, "identity.seed"),
			"--kid", console.StopKeyID, "--serial", strconv.FormatUint(l.Serial+1, 10), "--out", cfg.Stop.List}, more...)...)
	}

	presses("stopped under the earlier release", true, true)
	presses("lifted under it", false, true)
	lifted := inPlace()
	presses("stopped once more", true, true)
	stopped := inPlace()

	d.goesOver(t, binaries(t), ours)
	releases("over, stopped as it was", false)
	require.True(t, anna.shown("").CanStop)
	require.False(t, boris.overview("").CanStop)
	require.NoError(t, os.WriteFile(cfg.Stop.List, lifted, 0o600))
	releases("the list from before the stop put in its place", false)
	require.NoError(t, os.WriteFile(cfg.Stop.List, stopped, 0o600))
	presses("lifted under this one", false, true)
	presses("stopped under this one", true, true)
	d.startedAgain(t)
	releases("started again", false)

	d.goesOver(t, earlier, theirs)
	releases("back, with a list the earlier release does not read", false)
	presses("lifted there", false, false)
	d.goesOver(t, binaries(t), ours)
	releases("over again", false)
	presses("lifted here", false, true)

	byHand()
	d.goesOver(t, earlier, theirs)
	releases("back, with the next list signed by hand", true)
	presses("stopped there", true, true)
	presses("lifted there", false, true)
	d.goesOver(t, binaries(t), ours)
	releases("over again, after an order there", true)

	presses("stopped here", true, true)
	byHand("--all")
	d.goesOver(t, earlier, theirs)
	releases("back, with a stop signed by hand", false)
	d.goesOver(t, binaries(t), ours)
	releases("over again, with no order there", false)
	presses("stopped here, by the list that was signed by hand or the next", true, true)
	presses("lifted here", false, true)
}

// A person whose application is still the earlier release's works with servers of
// this one: it opens their passes, stops, lifts and moves a model. This one,
// started over the same directory, goes on from there.
func TestEarlierRelease_ItsApplicationWorksWithTheseServers(t *testing.T) {
	earlier := earlierPrograms(t)
	servers := []*deployment{startDeployment(t, true), startDeployment(t, false)}
	data, address := t.TempDir(), freePorts(t, 1)[0]
	cmd := exec.CommandContext(context.Background(), filepath.Join(earlier, "vgconsole"), "--data-dir", data, "--no-open",
		"--port", address[strings.LastIndex(address, ":")+1:], "--token", "tk")
	require.NoError(t, cmd.Start())
	ends := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	t.Cleanup(ends)
	asks := func(method, path, body string, out any) (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+address+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set(tokenHeader, "tk")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		if out != nil && resp.StatusCode == http.StatusOK {
			require.NoError(t, json.Unmarshal(raw, out), string(raw))
		}
		return resp.StatusCode, string(raw)
	}
	does := func(what, path, body string) (o Overview) {
		t.Helper()
		code, said := asks(http.MethodPost, path, body, &o)
		require.Equal(t, http.StatusOK, code, "%s: %s", what, said)
		return o
	}
	require.Eventually(t, func() bool { code, _ := asks(http.MethodGet, "/api/ping", "", nil); return code == http.StatusOK }, 20*time.Second, 50*time.Millisecond)

	var ids []string
	for _, d := range servers {
		ids = append(ids, does("a pass", "/api/join?lang=en", string(d.pass(t, "Anna", console.RoleOwner))).ServerID)
	}
	at := "&server=" + ids[0]
	require.True(t, does("the stop", "/api/stop?lang=en"+at, `{"stop":true,"reason":"test"}`).Stopped)
	servers[0].startedAgain(t)
	require.True(t, does("a check", "/api/check?lang=en"+at, "").Stopped, "started again, the server is stopped as it was")
	require.False(t, does("the lift", "/api/stop?lang=en"+at, `{"stop":false,"reason":""}`).Stopped)
	does("the move", "/api/move?lang=en"+at+"&to="+ids[1], "")
	require.True(t, journalHas(does("a check of the other server", "/api/check?lang=en&server="+ids[1], ""), "arrived"))

	ends()
	p := startedOver(t, data)
	for _, id := range ids {
		require.NotNil(t, lineTitled(p.overview(id), "Журнал цел"))
	}
	for _, stop := range []bool{true, false} {
		p.orders(ids[0], stop, "test")
		require.Nil(t, p.act("en", ids[0], actStop))
		require.Equal(t, stop, p.overview(ids[0]).Stopped)
	}
}
