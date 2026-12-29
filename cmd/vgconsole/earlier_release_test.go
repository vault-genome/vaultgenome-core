// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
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
// and over again (docs/operator/08_upgrading.md), with its stop pressed and
// lifted on each side. The stop is lost nowhere, and a list from before it is
// refused.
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
	// presses has the holder give an order, which is carried out.
	presses := func(when string, stop bool) {
		t.Helper()
		anna.orders("", stop, "test")
		require.Nil(t, anna.act("en", anna.shown("").ServerID, actStop), when)
		require.Equal(t, stop, anna.shown("").Stopped, when)
		releases(when, !stop)
	}

	presses("stopped under the earlier release", true)
	presses("lifted under it", false)
	lifted := inPlace()
	presses("stopped once more", true)
	stopped := inPlace()

	d.goesOver(t, binaries(t), ours)
	releases("over, stopped as it was", false)
	require.True(t, anna.shown("").CanStop)
	require.False(t, boris.overview("").CanStop)
	require.NoError(t, os.WriteFile(cfg.Stop.List, lifted, 0o600))
	releases("the list from before the stop put in its place", false)
	require.NoError(t, os.WriteFile(cfg.Stop.List, stopped, 0o600))
	presses("lifted under this one", false)
	presses("stopped under this one", true)
	d.startedAgain(t)
	releases("started again", false)

	d.goesOver(t, earlier, theirs)
	releases("back, stopped as it was", false)
	presses("lifted there", false)
	presses("stopped there", true)
	d.goesOver(t, binaries(t), ours)
	releases("over again, stopped as it was", false)
	presses("lifted here", false)
}

// earlierPage is the page of the earlier release's own application, a program
// that runs over the directory data until ends is called.
func earlierPage(t *testing.T, data string) (p *page, ends func()) {
	t.Helper()
	address := freePorts(t, 1)[0]
	cmd := exec.CommandContext(context.Background(), filepath.Join(earlierPrograms(t), "vgconsole"), "--data-dir", data, "--no-open",
		"--port", address[strings.LastIndex(address, ":")+1:], "--token", "tk")
	require.NoError(t, cmd.Start())
	ends = func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	t.Cleanup(ends)
	p = &page{t: t, host: address, h: &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: address})
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) { rw.WriteHeader(http.StatusBadGateway) },
	}}
	require.Eventually(t, func() bool {
		code, _ := p.do(http.MethodGet, "/api/ping", "", nil)
		return code == http.StatusOK
	}, 20*time.Second, 50*time.Millisecond)
	return p, ends
}

// A person whose application is still the earlier release's works with servers of
// this one: it opens their passes, stops, lifts and moves a model. This one,
// started over the same directory, goes on from there.
func TestEarlierRelease_ItsApplicationWorksWithTheseServers(t *testing.T) {
	earlierPrograms(t)
	servers := []*deployment{startDeployment(t, true), startDeployment(t, false)}
	data := t.TempDir()
	theirs, ends := earlierPage(t, data)

	var ids []string
	for _, d := range servers {
		var o Overview
		code, body := theirs.do(http.MethodPost, "/api/join?lang=en", string(d.pass(t, "Anna", console.RoleOwner)), &o)
		require.Equal(t, http.StatusOK, code, body)
		ids = append(ids, o.ServerID)
	}
	orders := func(p *page, id string, stop bool) {
		t.Helper()
		p.orders(id, stop, "test")
		require.Nil(t, p.act("en", id, actStop))
		require.Equal(t, stop, p.overview(id).Stopped)
	}
	orders(theirs, ids[0], true)
	servers[0].startedAgain(t)
	require.True(t, theirs.overview(ids[0]).Stopped, "started again, the server is stopped as it was")
	orders(theirs, ids[0], false)
	code, body := theirs.do(http.MethodPost, "/api/move?lang=en&server="+ids[0]+"&to="+ids[1], "", nil)
	require.Equal(t, http.StatusOK, code, body)
	theirs.settles()
	require.Contains(t, theirs.act("en", ids[0], actMove).Title, "The model is on the new server") // where no worker is to check it
	require.True(t, journalHas(theirs.overview(ids[1]), "Получена модель от сервера"))

	ends()
	p := startedOver(t, data)
	for _, id := range ids {
		require.NotNil(t, lineTitled(p.overview(id), "Журнал цел"))
	}
	orders(p, ids[0], true)
	orders(p, ids[0], false)
}
