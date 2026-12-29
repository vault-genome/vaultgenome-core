// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/test/porttest"
)

// The buttons against the real daemon: the real sagvd, provisioned by the real
// acpctl, under the simulated TEE, with no worker. What a worker adds is on
// hardware, in scripts/hardware-test/console.

var (
	buildOnce sync.Once
	binDir    string
	errBuild  error
)

// asItself has the test binary run as the program (itself).
const asItself = "VGCONSOLE_AS_ITSELF"

func TestMain(m *testing.M) {
	if os.Getenv(asItself) != "" {
		main()
		os.Exit(0)
	}
	code := m.Run()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// itself is what the program prints and complains of, and how it ends, where a
// person runs it in a terminal.
func itself(t *testing.T, args ...string) (said, complained string, code int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), asItself+"=1")
	var out, errs strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errs
	var failed *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &failed) {
		require.NoError(t, err)
	}
	return out.String(), errs.String(), cmd.ProcessState.ExitCode()
}

// What could not be opened is told of by its name, where nobody asked for it.
func TestTheProgramSaysWhatItCouldNotOpen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	said, complained, code := itself(t, "check", "--data-dir", dir)
	require.Equal(t, 1, code)
	require.Empty(t, said)
	require.Contains(t, complained, "has no pass: open one first")

	one := filepath.Join("servers", strings.Repeat("01", 8)+".json")
	require.NoError(t, os.WriteFile(filepath.Join(dir, one), []byte("{"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fleet.json"), []byte("{"), 0o600))
	said, complained, code = itself(t, "check", "--data-dir", dir)
	require.Equal(t, 1, code)
	require.Empty(t, said)
	require.Contains(t, complained, "vgconsole: "+one+": ")
	require.Contains(t, complained, "vgconsole: the fleet: ")
	require.NotContains(t, complained, "has no pass")

	said, complained, code = itself(t, "version")
	require.Zero(t, code)
	require.True(t, strings.HasPrefix(said, "vgconsole "))
	require.Empty(t, complained)
}

func binaries(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		binDir, errBuild = os.MkdirTemp("", "vgconsole-e2e-*")
		if errBuild != nil {
			return
		}
		for _, name := range []string{"sagvd", "acp-compute", "acpctl", "acp-keygen"} {
			out, err := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(binDir, name), "github.com/vault-genome/vaultgenome-core/cmd/"+name).CombinedOutput()
			if err != nil {
				errBuild = fmt.Errorf("go build %s: %w: %s", name, err, out)
				return
			}
		}
	})
	require.NoError(t, errBuild)
	return binDir
}

// freePorts are n loopback addresses of ports this test binary holds: no
// other test takes them while the binary lives (porttest).
func freePorts(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		out[i] = porttest.Addr(t)
	}
	return out
}

type deployment struct {
	dir     string
	bins    string // where its programs are
	address string
	cmd     *exec.Cmd
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), name, args...).CombinedOutput()
	require.NoError(t, err, "%s %v: %s", name, args, out)
	return string(out)
}

// startDeployment provisions a deployment with the console on and starts sagvd;
// with a model, one sealed genome is in its genome directory.
func startDeployment(t *testing.T, withModel bool) *deployment {
	t.Helper()
	return startDeploymentOf(t, binaries(t), withModel)
}

// startDeploymentOf is startDeployment with the programs in bins.
func startDeploymentOf(t *testing.T, bins string, withModel bool) *deployment {
	t.Helper()
	dir, err := os.MkdirTemp("", "vgc")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ports := freePorts(t, 5)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "base"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "worker"), 0o700))
	run(t, filepath.Join(bins, "acpctl"), "provision", "--out", filepath.Join(dir, "d"), "--bin-dir", bins, "--provider", "simulated", "--insecure-simulation",
		"--console-listen", ports[0], "--vault-listen", ports[1], "--api-listen", ports[2], "--vault-health", ports[3], "--worker-health", ports[4],
		"--door-python", "/bin/sh", "--base-model", filepath.Join(dir, "base"), "--worker-package", filepath.Join(dir, "worker"))
	if withModel {
		content := filepath.Join(dir, "content")
		require.NoError(t, os.MkdirAll(content, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(content, "weights.bin"), []byte("a model, for the test"), 0o600))
		run(t, filepath.Join(bins, "acpctl"), "genome", "seal", "--content-dir", content,
			"--output", filepath.Join(dir, "d", "genomes", "gen-0.genome"), "--key-out", filepath.Join(dir, "d", "genomes", "gen-0.key"))
	}
	d := &deployment{dir: dir, bins: bins, address: ports[0]}
	d.start(t)
	return d
}

// start starts the daemon, and waits for its console's listener.
func (d *deployment) start(t *testing.T) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), filepath.Join(d.bins, "sagvd"), "-config", filepath.Join(d.dir, "d", "sagvd.json"))
	require.NoError(t, cmd.Start())
	d.cmd = cmd
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", d.address, time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		require.True(t, time.Now().Before(deadline), "the listener did not come up")
		time.Sleep(50 * time.Millisecond)
	}
}

// dies ends the daemon as a power cut does.
func (d *deployment) dies(t *testing.T) {
	t.Helper()
	require.NoError(t, d.cmd.Process.Kill())
	_ = d.cmd.Wait()
}

// startedAgain ends it so, and starts it anew.
func (d *deployment) startedAgain(t *testing.T) {
	t.Helper()
	d.dies(t)
	d.start(t)
}

func (d *deployment) pass(t *testing.T, name string, role console.Role) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "p.vgpass")
	run(t, filepath.Join(d.bins, "acpctl"), "console", "invite", "--sagvd-config", filepath.Join(d.dir, "d", "sagvd.json"), "--worker-config", filepath.Join(d.dir, "d", "acp-compute.json"),
		"--address", d.address, "--label", name+"'s server", "--name", name, "--role", string(role), "--out", out)
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	return raw
}

// page is the application's page handler for one person, as their browser
// reaches it.
type page struct {
	t    *testing.T
	app  *App // nil where the application is a program of its own (earlierPage)
	h    http.Handler
	host string
}

func newPage(t *testing.T) *page {
	t.Helper()
	return startedOver(t, t.TempDir())
}

// startedOver is the page of the program that is started over a directory.
func startedOver(t *testing.T, dir string) *page {
	t.Helper()
	a, err := newApp(dir)
	require.NoError(t, err)
	a.takeUp()
	const addr = "127.0.0.1:7000"
	return &page{t: t, app: a, host: addr, h: newWeb(a, "tk", addr).handler()}
}

func (p *page) do(method, target, body string, out any) (int, string) {
	p.t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = p.host
	req.Header.Set(tokenHeader, "tk")
	rec := httptest.NewRecorder()
	p.h.ServeHTTP(rec, req)
	if out != nil && rec.Code == http.StatusOK {
		require.NoError(p.t, json.Unmarshal(rec.Body.Bytes(), out), rec.Body.String())
	}
	return rec.Code, rec.Body.String()
}

// overview has a server checked, as the page does, and is what the page shows
// once that is over.
func (p *page) overview(server string) (o Overview) {
	p.t.Helper()
	code, body := p.do(http.MethodPost, "/api/check?lang=ru&server="+server, "", &o)
	require.Equal(p.t, http.StatusOK, code, body)
	return p.waits(o, func(o Overview) bool { return !o.Checking })
}

// waits asks for a server as the page does, until it is as is says.
func (p *page) waits(o Overview, is func(Overview) bool) Overview {
	p.t.Helper()
	require.Eventually(p.t, func() bool {
		if is(o) {
			return true
		}
		of := o.ServerID
		o = Overview{}
		code, body := p.do(http.MethodGet, "/api/overview?lang=ru&server="+of, "", &o)
		require.Equal(p.t, http.StatusOK, code, body)
		return false
	}, 2*patience, time.Millisecond)
	return o
}

// tries has a server bring its model back, as the page's button does, and gives
// how that ended.
func (p *page) tries(server string) TrialLine {
	p.t.Helper()
	var o Overview
	code, body := p.do(http.MethodPost, "/api/restore?lang=ru&server="+server, "", &o)
	require.Equal(p.t, http.StatusOK, code, body)
	return *p.waits(o, func(o Overview) bool { return o.Trial.Over }).Trial
}

// shown is a server as the page shows it, with nothing asked anew. Of one that
// is being checked for the first time, the page asks again until it is known.
func (p *page) shown(server string) (o Overview) {
	p.t.Helper()
	require.Eventually(p.t, func() bool {
		o = Overview{}
		code, body := p.do(http.MethodGet, "/api/overview?lang=ru&server="+server, "", &o)
		require.Equal(p.t, http.StatusOK, code, body)
		return o.Verdict != "unknown"
	}, patience, time.Millisecond)
	return o
}

// orders has a server stopped, or its stop lifted, as the page's buttons do,
// and waits until nothing of it goes on.
func (p *page) orders(server string, stop bool, reason string) {
	p.t.Helper()
	order, err := json.Marshal(map[string]any{"stop": stop, "reason": reason, "serial": p.shown(server).StopSerial})
	require.NoError(p.t, err)
	var told Acts
	code, body := p.do(http.MethodPost, "/api/stop?lang=ru&server="+server, string(order), &told)
	require.Equal(p.t, http.StatusOK, code, body)
	require.NotEmpty(p.t, told.Shown, "the page hears at once how it goes")
	p.settles()
}

// settles waits until nothing goes on of what was ordered.
func (p *page) settles() {
	p.t.Helper()
	if p.app == nil {
		require.Eventually(p.t, func() bool {
			var all Acts
			code, body := p.do(http.MethodGet, "/api/acts?lang=en", "", &all)
			require.Equal(p.t, http.StatusOK, code, body)
			return !slices.ContainsFunc(all.Acts, func(a Act) bool { return !a.Over })
		}, time.Minute, 20*time.Millisecond)
		return
	}
	over := make(chan struct{})
	go func() {
		defer close(over)
		p.app.acts.Wait()
	}()
	select {
	case <-over:
	case <-time.After(time.Minute):
		p.t.Fatal("what was ordered goes on")
	}
}

// act is what the pages show of an order of a kind at a server: nil where that
// is nothing.
func (p *page) act(lang, server, what string) *Act {
	p.t.Helper()
	var all Acts
	code, body := p.do(http.MethodGet, "/api/acts?lang="+lang, "", &all)
	require.Equal(p.t, http.StatusOK, code, body)
	for i := range all.Acts {
		if all.Acts[i].Server == server && all.Acts[i].What == what {
			return &all.Acts[i]
		}
	}
	return nil
}

func lineTitled(o Overview, title string) *CheckLine {
	for i := range o.Lines {
		if strings.Contains(o.Lines[i].Title, title) {
			return &o.Lines[i]
		}
	}
	return nil
}

func journalHas(o Overview, text string) bool {
	for _, j := range o.Journal {
		if strings.Contains(j.Text, text) {
			return true
		}
	}
	return false
}

// A person's whole path through the page, against the real daemon: a pass, what
// is shown, the stop and its lifting, inviting and closing, each on the record.
func TestThePageAgainstTheDaemon(t *testing.T) {
	d := startDeployment(t, false)
	p := newPage(t)

	var empty []map[string]string
	code, _ := p.do(http.MethodGet, "/api/servers", "", &empty)
	require.Equal(t, http.StatusOK, code)
	require.Empty(t, empty)
	code, body := p.do(http.MethodPost, "/api/join?lang=ru", "this is a photo", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, "vgpass")

	pass := d.pass(t, "Anna", console.RoleOwner)
	var o Overview
	code, body = p.do(http.MethodPost, "/api/join?lang=ru", string(pass), &o)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "Anna", o.You)
	require.True(t, o.CanStop && o.CanRestore && o.CanInvite, "the first owner holds the stop")
	require.Equal(t, "attention", o.Verdict)
	require.Contains(t, o.Where, "Учебный")
	require.NotNil(t, lineTitled(o, "Второго сервера нет"))
	require.True(t, journalHas(o, "Anna получает доступ"))
	require.True(t, journalHas(o, "Аварийная остановка готова"))

	// Opened again, as the first screen opens it, it leads to the page of servers.
	code, body = p.do(http.MethodPost, "/api/open", string(pass), nil)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"page":"/servers"}`, body)

	// The pass is kept without its code.
	stored, err := os.ReadFile(filepath.Join(p.app.dir, "servers", o.ServerID+".json"))
	require.NoError(t, err)
	require.NotContains(t, string(stored), "invite_code", string(stored))

	code, _ = p.do(http.MethodGet, "/api/overview?lang=en", "", &o)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "Working. Items to review: 2", o.Headline)

	// With no model there is nothing to bring back, in plain words.
	require.Contains(t, p.tries("").Failed, "запечатанной модели")
	at, err := p.app.Server("")
	require.NoError(t, err)
	for _, id := range []string{"none", "../../escape"} {
		_, err = at.job(t.Context(), id)
		require.True(t, refusedFor(err, "job_not_found"), err)
	}

	// The stop.
	p.orders("", true, "test")
	o = p.shown("")
	require.True(t, o.Stopped)
	require.Equal(t, "stopped", o.Verdict)
	require.True(t, journalHas(o, "АВАРИЙНАЯ ОСТАНОВКА ВКЛЮЧЕНА. Кто: Anna. Причина: test"))
	require.False(t, o.CanMove, "a server under a stop hands nothing over")
	for _, order := range []string{"not json", `{}`, `{"reason":"none"}`, `{"stop":false}`} {
		code, body = p.do(http.MethodPost, "/api/stop?lang=ru", order, nil)
		require.Equal(t, http.StatusUnprocessableEntity, code, "it does not say what is to be lifted")
		require.Contains(t, body, "из другой версии программы")
	}
	code, _ = p.do(http.MethodPost, "/api/stop?server=nobody", `{"stop":true}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	code, _ = p.do(http.MethodPost, "/api/seen?server=nobody&what=stop", "", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	p.settles()
	require.True(t, p.overview("").Stopped)
	p.orders("", false, "")
	o = p.shown("")
	require.False(t, o.Stopped)
	require.True(t, journalHas(o, "Аварийная остановка снята. Кто: Anna"))
	require.Nil(t, p.act("ru", o.ServerID, actStop), "what went well is seen where it was ordered")

	// An invited person sees and cannot act; closed, they are out.
	var inv map[string]string
	code, body = p.do(http.MethodPost, "/api/invite", `{"name":"Oleg K.","role":"viewer"}`, &inv)
	require.Equal(t, http.StatusOK, code, body)
	code, _ = p.do(http.MethodPost, "/api/invite", `{"name":"<script>","role":"viewer"}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	code, _ = p.do(http.MethodPost, "/api/invite", "not json", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)

	oleg := newPage(t)
	var ov Overview
	code, body = oleg.do(http.MethodPost, "/api/join?lang=ru", inv["pass"], &ov)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "Oleg K.", ov.You)
	require.False(t, ov.CanRestore || ov.CanStop || ov.CanInvite || ov.CanMove)
	require.Contains(t, oleg.tries("").Failed, "не позволяет")

	o = p.overview("")
	require.Len(t, o.People, 2)
	var olegKey string
	for _, person := range o.People {
		if person.Name == "Oleg K." {
			olegKey = person.PublicKeyHex
			require.False(t, person.HoldsStop)
		} else {
			require.True(t, person.HoldsStop && person.You)
		}
	}
	code, _ = p.do(http.MethodPost, "/api/remove", "not json", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	code, body = p.do(http.MethodPost, "/api/remove?lang=ru", `{"public_key_hex":"`+olegKey+`"}`, &o)
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, o.People, 1)
	ov = oleg.overview("")
	require.Equal(t, "offline", ov.Verdict, "shut out, the page says so")
	require.Contains(t, ov.Lines[0].Text, "больше нет доступа")

	// A pass opened again on the same computer is not an error; used elsewhere it is.
	code, _ = p.do(http.MethodPost, "/api/join?lang=ru", string(pass), &o)
	require.Equal(t, http.StatusOK, code)
	other := newPage(t)
	code, body = other.do(http.MethodPost, "/api/join?lang=ru", string(pass), nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, "уже использован")
	code, _ = other.do(http.MethodPost, "/api/check", "", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code, "no server yet")

	// The application comes back to its servers.
	again, err := newApp(p.app.dir)
	require.NoError(t, err)
	require.Len(t, again.Servers(), 1)
	require.Equal(t, "Anna", again.Servers()[0].you.Name)
	s, err := again.Server("")
	require.NoError(t, err)
	_, err = s.check(context.Background())
	require.NoError(t, err)
	require.NoError(t, s.refreshJournal(context.Background()))
	_, err = again.Server("no such id")
	require.Error(t, err)

	// A journal the walk finds broken is said so, with its record's number.
	s.mu.Lock()
	evt := s.events[0]
	evt.Payload = []byte(`{"changed":true}`)
	s.events = append([]audit_event.AuditEvent{evt}, s.events[1:]...)
	s.first = 0
	s.mu.Unlock()
	_, err = console.VerifyEvents(s.events, 0, nil, s.resolver)
	var broken *console.BrokenJournalError
	require.True(t, errors.As(err, &broken))
	s.mu.Lock()
	s.journalErr = err
	s.mu.Unlock()
	o2 := again.overview(s, "ru")
	require.Contains(t, lineTitled(o2, "Журнал повреждён").Text, "номер 1")
	s.mu.Lock()
	s.journalErr = errors.New("connection reset")
	s.mu.Unlock()
	require.NotNil(t, lineTitled(again.overview(s, "en"), "could not be read"))
}

// The stop is handed on as docs/operator/10_console.md has it, by the programs
// that it names. From the change of the key to the new holder's list the server
// gives out nothing; from there on the button is theirs.
func TestTheStopIsHandedOn(t *testing.T) {
	d := startDeployment(t, false)
	joins := func(name string) *page {
		p := newPage(t)
		code, body := p.do(http.MethodPost, "/api/join", string(d.pass(t, name, console.RoleOwner)), nil)
		require.Equal(t, http.StatusOK, code, body)
		return p
	}
	before, after := joins("Anna"), joins("Olena")
	before.orders("", true, "incident 12")
	last := before.shown("").StopSerial

	key, _, code := itself(t, "key", "--data-dir", after.app.dir)
	require.Zero(t, code)
	at := filepath.Join(d.dir, "d", "console")
	require.NoError(t, os.WriteFile(filepath.Join(at, "operator_stop.pem"), []byte(key), 0o644))
	config := filepath.Join(d.dir, "d", "sagvd.json")
	was, err := os.ReadFile(config)
	require.NoError(t, err)
	kid := console.StopKeyID + "-2"
	require.Equal(t, 1, bytes.Count(was, []byte(`"`+console.StopKeyID+`"`)))
	require.NoError(t, os.WriteFile(config, bytes.ReplaceAll(was, []byte(`"`+console.StopKeyID+`"`), []byte(`"`+kid+`"`)), 0o600))
	d.startedAgain(t)
	require.Equal(t, "Сервер ничего не выдаёт", after.overview("").Headline)

	raw, err := os.ReadFile(filepath.Join(at, "tls.crt"))
	require.NoError(t, err)
	cert, _ := pem.Decode(raw)
	run(t, filepath.Join(binaries(t), "acpctl"), "stop", "issue", "--key", filepath.Join(after.app.dir, "identity.seed"),
		"--kid", kid+"@"+console.CertSHA256(cert.Bytes), "--serial", strconv.FormatUint(last+1, 10), "--out", filepath.Join(at, "stop_list.json"))
	o := after.overview("")
	require.True(t, o.CanStop)
	require.False(t, o.Stopped)
	require.Contains(t, lineTitled(o, "Аварийная остановка готова").Text, "Olena")
	require.False(t, before.overview("").CanStop)
	after.orders("", true, "")
	require.True(t, after.shown("").Stopped)
	d.startedAgain(t)
	require.True(t, after.overview("").Stopped)

	code, body := after.do(http.MethodPost, "/api/remove", `{"public_key_hex": "`+before.app.publicKeyHex()+`"}`, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, after.overview("").People, 1)
}

// A stop is not undone by putting an older list in its place, while the
// server runs or while it is down. Where the list is the one before the
// stop, the stop stays on. Over any other the server gives out nothing and
// says why, and the holder's next list is taken: it follows the one the
// server's journal names.
func TestTheStopOutlivesItsFile(t *testing.T) {
	d := startDeployment(t, false)
	p := newPage(t)
	var o Overview
	code, body := p.do(http.MethodPost, "/api/join?lang=ru", string(d.pass(t, "Anna", console.RoleOwner)), &o)
	require.Equal(t, http.StatusOK, code, body)
	place := filepath.Join(d.dir, "d", "console", "stop_list.json")
	placed := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(place)
		require.NoError(t, err)
		return raw
	}
	press := func(stop bool) {
		t.Helper()
		p.orders("", stop, "test")
		require.Equal(t, stop, p.shown("").Stopped)
	}

	first := placed()
	press(true)
	require.NoError(t, os.WriteFile(place, first, 0o644))
	require.True(t, p.overview("").Stopped, "while the server runs")
	d.startedAgain(t)
	require.True(t, p.overview("").Stopped, "and once it was started again")

	press(false)
	press(true)
	require.NoError(t, os.WriteFile(place, first, 0o644))
	for range 2 {
		o = p.overview("")
		require.NotNil(t, lineTitled(o, "Аварийная остановка не читается"), o.Lines)
		require.Equal(t, "Сервер ничего не выдаёт", o.Headline)
		require.True(t, o.CanStop)
		require.False(t, o.CanMove)
		d.startedAgain(t)
	}
	press(true)
	require.NotEqual(t, first, placed())
	press(false)
	require.Nil(t, lineTitled(p.overview(""), "Аварийная остановка не читается"))
}

// between has every answer to a request for the server's journal go through
// it, or fail.
type between struct {
	http.RoundTripper
	page func(p *console.JournalPage) error
}

func (b *between) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := b.RoundTripper.RoundTrip(r)
	if err != nil || b.page == nil || r.URL.Path != "/v1/console/journal" {
		return resp, err
	}
	defer func() { _ = resp.Body.Close() }()
	var p console.JournalPage
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, err
	}
	if err := b.page(&p); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	return resp, err
}

// The journal a person reads goes on from what was verified before. A copy of
// it made earlier, put back in its place, is told: it reads and verifies, and
// records are gone from it. A segment that is closed meanwhile is none of
// that, and what could not be read just now is not called intact. One that was
// found damaged stays so until a new pass begins the count anew.
func TestTheJournalOnlyGoesOn(t *testing.T) {
	d := startDeployment(t, false)
	p := newPage(t)
	var s *server
	var at *between
	opens := func(pass []byte) {
		t.Helper()
		code, body := p.do(http.MethodPost, "/api/open", string(pass), nil)
		require.Equal(t, http.StatusOK, code, body)
		var err error
		s, err = p.app.Server("")
		require.NoError(t, err)
		at = &between{RoundTripper: s.client.Transport}
		s.client.Transport = at
	}
	pass := d.pass(t, "Anna", console.RoleOwner)
	opens(pass)
	look := func() Overview {
		t.Helper()
		var o Overview
		code, body := p.do(http.MethodPost, "/api/check?lang=en", "", &o)
		require.Equal(t, http.StatusOK, code, body)
		return o
	}
	intact := func() {
		t.Helper()
		o := look()
		require.NotNil(t, lineTitled(o, "The journal is intact"), o.Lines)
	}
	// acts puts that many records in the journal, and the page does not look.
	stop := false
	acts := func(n int) {
		t.Helper()
		for range n {
			res, err := s.check(t.Context())
			require.NoError(t, err)
			stop = !stop
			require.NoError(t, p.app.setStop(t.Context(), s, res.State.Stop, stop, "test"))
		}
	}
	intact()

	// What the server gives is not what its chip named.
	acts(1)
	for _, c := range []struct {
		what string
		page func(p *console.JournalPage) error
		line string
	}{
		{"it cannot be reached", func(*console.JournalPage) error { return errors.New("connection reset") }, "The journal could not be read just now"},
		{"it gives nothing", func(p *console.JournalPage) error { p.Events = nil; return nil }, "The journal could not be read just now"},
		{"it begins later", func(p *console.JournalPage) error { p.From++; return nil }, "The journal could not be read just now"},
		{"it says it has fewer", func(p *console.JournalPage) error { p.Total = 1; return nil }, "The journal is damaged"},
		{"a record is another", func(p *console.JournalPage) error { p.Events[0].Payload = []byte(`{}`); return nil }, "The journal is damaged"},
	} {
		at.page = c.page
		o := look()
		require.NotNil(t, lineTitled(o, c.line), "%s: %v", c.what, o.Lines)
		require.Nil(t, lineTitled(o, "The journal is intact"), c.what)
		require.True(t, journalHas(o, "The emergency stop is ready"), "%s: what was verified before stays on the page", c.what)
		at.page = nil
		if c.line == "The journal is damaged" {
			require.NotNil(t, lineTitled(look(), c.line), c.what)
			opens(d.pass(t, "Anna", console.RoleOwner))
		}
		intact()
		acts(1)
	}
	intact()

	// Segments are closed while the page does not look.
	config := filepath.Join(d.dir, "d", "sagvd.json")
	raw, err := os.ReadFile(config)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"segment_events": 100000`)
	require.NoError(t, os.WriteFile(config, bytes.Replace(raw, []byte(`"segment_events": 100000`), []byte(`"segment_events": 3`), 1), 0o600))
	d.startedAgain(t)
	acts(4)
	intact()
	acts(4)
	intact()

	// The log as it was, put back.
	require.NoError(t, os.WriteFile(config, raw, 0o600))
	d.dies(t)
	log := filepath.Join(d.dir, "d", "audit", "returnpath-audit.db")
	copied, err := os.ReadFile(log)
	require.NoError(t, err)
	d.start(t)
	acts(2)
	intact()
	had := s.first + len(s.events)
	d.dies(t)
	require.NoError(t, os.WriteFile(log, copied, 0o600))
	d.start(t)
	damaged := func(why string) {
		t.Helper()
		o := look()
		line := lineTitled(o, "The journal is damaged")
		require.NotNil(t, line, "%s: %v", why, o.Lines)
		require.Contains(t, line.Text, fmt.Sprintf("it had %d and has %d", had, had-2), why)
		require.Len(t, o.Journal, min(s.last.State.Audit.Events-s.first, len(o.Journal)))
		require.Equal(t, s.last.State.Audit.Events, s.first+len(s.events), "what is there now is read: "+why)
	}
	damaged("it is shorter")
	acts(1)
	damaged("it is shorter still")
	acts(3)
	damaged("it is longer by now, and another")

	// The window started again knows how far it had verified it, also where the
	// pass is opened once more that it has the server from, until a new one for
	// the server is opened in it.
	*p = *startedOver(t, p.app.dir)
	s, err = p.app.Server("")
	require.NoError(t, err)
	damaged("the window was started again")
	opens(pass)
	damaged("the pass was opened again")
	boris := d.pass(t, "Boris", console.RoleViewer)
	_, err = newPage(t).app.Join(boris)
	require.NoError(t, err)
	opens(boris)
	damaged("the pass of somebody else was used up")
	var forged console.Pass
	require.NoError(t, json.Unmarshal(pass, &forged))
	forged.InviteCode, forged.ExpiresAt = strings.Repeat("0", 64), time.Now().Add(time.Hour)
	nobodys, err := json.Marshal(forged)
	require.NoError(t, err)
	opens(nobodys)
	damaged("nobody gave a pass with that code")
	opens(d.pass(t, "Anna", console.RoleOwner))
	intact()
	opens(pass)
	intact()
}

// A daemon that is gone is not a server that failed its proof, and a chip that
// answers wrongly outranks everything remembered.
func TestThePageWhenThingsGoWrong(t *testing.T) {
	d := startDeployment(t, false)
	p := newPage(t)
	var o Overview
	code, body := p.do(http.MethodPost, "/api/join?lang=ru", string(d.pass(t, "Anna", console.RoleOwner)), &o)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "attention", o.Verdict)

	s, err := p.app.Server("")
	require.NoError(t, err)

	// The same listener, another pin: the page refuses what it hears.
	honest := s.verifier
	wrong := s.pass.Pin
	wrong.MeasurementHex = strings.Repeat("ab", 32)
	_, s.verifier, err = wrong.Verifier(s.cacheDir)
	require.NoError(t, err)
	o = p.overview("")
	require.Equal(t, "unproven", o.Verdict)
	require.Len(t, o.Lines, 1, "nothing remembered is shown beside a failed proof")
	require.True(t, o.CanStop, "a stop asks for no proof")
	require.False(t, o.CanMove)
	s.verifier = honest
	require.Equal(t, "attention", p.overview("").Verdict, "a check that passes clears it")

	// A pass is used up by whoever opens it, and the server it names is theirs
	// from then on, also where it does not prove itself at the first check.
	var pass console.Pass
	require.NoError(t, json.Unmarshal(d.pass(t, "Boris", console.RoleViewer), &pass))
	pass.Pin.MeasurementHex = wrong.MeasurementHex
	raw, err := json.Marshal(pass)
	require.NoError(t, err)
	boris, err := newApp(t.TempDir())
	require.NoError(t, err)
	s, err = boris.Join(raw)
	require.NoError(t, err)
	require.Equal(t, "unproven", boris.overview(s, "en").Verdict)
	boris, err = newApp(boris.dir)
	require.NoError(t, err)
	require.Len(t, boris.Servers(), 1)
	require.Equal(t, "Boris", boris.Servers()[0].you.Name)
	require.Empty(t, boris.Servers()[0].pass.InviteCode)

	d.dies(t)
	o = p.overview("")
	require.Equal(t, "offline", o.Verdict)
	require.Contains(t, o.Lines[0].Text, "не отвечает")
}

// TestThePageShowsTheNewestAnswer: a page asks every minute, and a person may
// press the stop while that answer is on its way. It tells of the time before
// the stop, and it is not shown over the answer after it. One that proves
// nothing is told all the same.
func TestThePageShowsTheNewestAnswer(t *testing.T) {
	d := startDeployment(t, true)
	p := newPage(t)
	var o Overview
	code, body := p.do(http.MethodPost, "/api/join?lang=en", string(d.pass(t, "Anna", console.RoleOwner)), &o)
	require.Equal(t, http.StatusOK, code, body)
	id := o.ServerID
	s, err := p.app.Server(id)
	require.NoError(t, err)
	asks := func(method, path, body string) (o Overview) {
		t.Helper()
		code, said := p.do(method, path+"?lang=en&server="+id, body, &o)
		require.Equal(t, http.StatusOK, code, said)
		return o
	}
	daemon, stop := s.client.Transport, false

	type came func(*http.Response) (*http.Response, error)
	asSent := came(func(r *http.Response) (*http.Response, error) { return r, nil })
	cutOff := came(func(*http.Response) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
	proofless := came(func(*http.Response) (*http.Response, error) {
		return answer(t, http.StatusOK, console.CheckResponse{}), nil
	})
	for _, late := range []struct {
		name, path string
		comes      came
		tells      string
	}{
		{"the state", "/v1/console/check", asSent, ""},
		{"no state", "/v1/console/check", cutOff, ""},
		{"no proof", "/v1/console/check", proofless, "unproven"},
		{"the journal", "/v1/console/journal", asSent, ""},
		{"no journal", "/v1/console/journal", cutOff, ""},
	} {
		t.Run(late.name, func(t *testing.T) {
			// A record more, which the earlier check has to read.
			code, body := p.do(http.MethodPost, "/api/invite?server="+id, `{"name":"Boris","role":"viewer"}`, nil)
			require.Equal(t, http.StatusOK, code, body)
			held, comes, earlier := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var one atomic.Bool
			s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				resp, err := daemon.RoundTrip(r)
				if err == nil && r.URL.Path == late.path && one.CompareAndSwap(false, true) {
					close(held)
					<-comes
					return late.comes(resp)
				}
				return resp, err
			})
			go func() {
				defer close(earlier)
				_, _ = s.refresh(t.Context())
			}()
			<-held
			stop = !stop
			p.orders(id, stop, "")
			pressed := asks(http.MethodGet, "/api/overview", "")
			require.Equal(t, stop, pressed.Stopped)
			close(comes)
			<-earlier
			shown := asks(http.MethodGet, "/api/overview", "")
			require.Greater(t, shown.Shown, pressed.Shown)
			if late.tells == "" {
				shown.Shown = pressed.Shown
				require.Equal(t, pressed, shown)
				return
			}
			require.Equal(t, late.tells, shown.Verdict)
			shown = asks(http.MethodPost, "/api/check", "")
			require.Equal(t, pressed.Verdict, shown.Verdict)
			require.Equal(t, stop, shown.Stopped)
		})
	}
}

// The move button against two real daemons, with a sealed model: the bundle
// arrives byte for byte and the envelope with it, and the source's and the
// target's journals say so. The restore on hardware is the kit's.
func TestTheMoveAgainstTwoDaemons(t *testing.T) {
	first := startDeployment(t, true)
	second := startDeployment(t, false)
	p := newPage(t)

	var o Overview
	pass := string(first.pass(t, "Anna", console.RoleOwner))
	code, body := p.do(http.MethodPost, "/api/join?lang=ru", pass, &o)
	require.Equal(t, http.StatusOK, code, body)
	firstID := o.ServerID
	require.True(t, o.CanMove)
	require.Empty(t, o.Targets)

	o = Overview{}
	code, body = p.do(http.MethodPost, "/api/join?lang=ru", string(second.pass(t, "Anna", console.RoleOwner)), &o)
	require.Equal(t, http.StatusOK, code, body)
	secondID := o.ServerID
	require.Len(t, o.AllServers, 2)
	require.Equal(t, firstID, o.AllServers[0].ID, "in the order a person got them")

	o = p.overview(firstID)
	require.NotNil(t, lineTitled(o, "Есть куда перенести"))
	require.Len(t, o.Targets, 1)

	// A page has a move begun, and every page shows how it goes.
	shows := func() *Act {
		t.Helper()
		return p.act("ru", firstID, actMove)
	}
	begin := func() Act {
		t.Helper()
		var all Acts
		code, body := p.do(http.MethodPost, "/api/move?lang=ru&server="+firstID+"&to="+secondID, "", &all)
		require.Equal(t, http.StatusOK, code, body)
		require.Len(t, all.Acts, 1)
		require.False(t, all.Acts[0].Over)
		return all.Acts[0]
	}
	goes := func(as string, is func(*Act) bool) Act {
		t.Helper()
		for until := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			a := shows()
			if a != nil && is(a) {
				return *a
			}
			require.True(t, time.Now().Before(until), "%s: %+v", as, a)
		}
	}
	over := func(a *Act) bool { return a.Over }
	seen := func() {
		t.Helper()
		code, body := p.do(http.MethodPost, "/api/seen?what=move&server="+firstID, "", nil)
		require.Equal(t, http.StatusOK, code, body)
	}
	require.Nil(t, shows())
	source, err := p.app.Server(firstID)
	require.NoError(t, err)
	target, err := p.app.Server(secondID)
	require.NoError(t, err)

	// With a stop on the second server the first sends nothing. How it ended
	// stays on the pages, over a new start of the program too, until the person
	// has read it.
	p.orders(secondID, true, "")
	begin()
	a := goes("it is refused", over)
	require.False(t, a.OK)
	require.False(t, a.CanStopOld)
	require.Contains(t, a.Title, "Перенос не закончился")
	require.Contains(t, a.Text, "На новом сервере включена")
	p.settles()
	again := startedOver(t, p.app.dir)
	require.Equal(t, a, *again.act("ru", firstID, actMove))
	require.Contains(t, again.act("en", firstID, actMove).Text, "The emergency stop is on at the new server")
	seen()
	require.Nil(t, shows())
	require.Nil(t, startedOver(t, p.app.dir).act("ru", firstID, actMove))
	p.orders(secondID, false, "")

	for _, to := range []string{"server=" + firstID + "&to=" + firstID, "server=" + firstID + "&to=nobody", "server=nobody&to=" + firstID} {
		code, body = p.do(http.MethodPost, "/api/move?"+to, "", nil)
		require.Equal(t, http.StatusUnprocessableEntity, code, body)
	}

	// The first server takes its time. No page has to wait for it: this
	// program does, and does not leave.
	takesItsTime := func(source *server) (answers chan struct{}) {
		answers = make(chan struct{})
		onItsWay(source, "/v1/console/move", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			resp, err := send(r)
			select {
			case <-answers:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return resp, err
		})
		return answers
	}
	answers := takesItsTime(source)
	// And the second has a worker, which brings the model back.
	worker, other := make(chan console.JobSummary), target.client.Transport
	target.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/console/restore-check":
			return answer(t, http.StatusOK, console.RestoreResponse{JobID: "job-1"}), nil
		case "/v1/console/jobs/job-1":
			return answer(t, http.StatusOK, <-worker), nil
		}
		return other.RoundTrip(r)
	})
	works := func(check console.JobSummary) {
		t.Helper()
		select {
		case worker <- check:
		case <-time.After(30 * time.Second):
			t.Fatalf("the new server is not asked: %+v", shows())
		}
	}
	a = begin()
	require.Equal(t, "Модель переносится: "+source.pass.ServerLabel+" → "+target.pass.ServerLabel, a.Title)
	require.Equal(t, 1, a.Step)
	require.Equal(t, 6, a.Steps)
	require.True(t, p.app.underWay())
	goes("the second server has the model", func(*Act) bool {
		return journalHas(p.overview(secondID), "Получена модель от сервера")
	})
	o = p.overview(secondID)
	require.Len(t, o.People, 2, "the source's listener is on the list for the move")
	res, err := target.check(t.Context())
	require.NoError(t, err)
	require.Greater(t, time.Until(*res.State.People[1].ExpiresAt), console.MoveMaxTime, "for as long as one may take")

	// Neither another order nor the pass, opened again as a second click on it
	// does, takes the move from the pages or its place from the first server.
	code, body = p.do(http.MethodPost, "/api/open", pass, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, a, *shows())
	seen()
	require.Equal(t, a, *shows(), "it is not over")
	code, body = p.do(http.MethodPost, "/api/move?lang=ru&server="+firstID+"&to="+secondID, "", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, "уже переносит модель")
	require.Equal(t, a, *shows())
	require.Len(t, p.overview(secondID).People, 2)

	close(answers)
	works(console.JobSummary{Status: "running", State: "external_compute"})
	a = goes("the new server brings the model back", func(a *Act) bool { return a.Step == 4 })
	require.Contains(t, a.Text, "восстанавливается")
	require.False(t, a.Over)
	require.Len(t, p.overview(secondID).People, 1, "its business there is done")
	works(console.JobSummary{Status: "succeeded", State: "terminated", GateLevel: "EXACT", Fixtures: 4})
	p.settles()
	require.False(t, p.app.underWay())
	a = *shows()
	require.True(t, a.Over)
	require.True(t, a.OK)
	require.Contains(t, a.Title, "Модель перенесена")
	require.Contains(t, a.Text, "Модель вернулась точно такой же. Осталось два шага")
	require.True(t, a.CanStopOld)

	want, err := os.ReadFile(filepath.Join(first.dir, "d", "genomes", "gen-0.genome"))
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(second.dir, "d", "genomes", "gen-0.genome"))
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.FileExists(t, filepath.Join(second.dir, "d", "genomes", "gen-0.genome.escrow"))
	require.NoFileExists(t, filepath.Join(second.dir, "d", "genomes", "gen-0.key"), "the key does not travel in the clear")

	o = p.shown(firstID)
	require.True(t, journalHas(o, "Приказ о переносе"))
	require.True(t, journalHas(o, "Модель передана на сервер"))

	// The offer to stop the old server is as good after a new start of the
	// program, and gone once that is stopped, whoever stopped it.
	again = startedOver(t, p.app.dir)
	require.Equal(t, a, *again.act("ru", firstID, actMove), "how the stop stood there is known before anything is asked")
	again.overview(firstID)
	require.Equal(t, a, *again.act("ru", firstID, actMove))
	p.orders(firstID, true, "")
	a = *shows()
	require.False(t, a.CanStopOld)
	require.Contains(t, a.Text, "Старый сервер остановлен. Остался один шаг")
	require.Contains(t, again.act("ru", firstID, actMove).Text, "Осталось два шага")
	again.overview(firstID)
	require.Equal(t, a, *again.act("ru", firstID, actMove))
	p.orders(firstID, false, "")

	// The same model cannot be sent over it, and the target is left as it was.
	begin()
	a = goes("it is refused", over)
	require.Contains(t, a.Text, "уже есть на новом сервере")
	require.Contains(t, a.Title, "Перенос не закончился")
	require.Len(t, p.overview(secondID).People, 1, "a move that did not happen leaves no server on the list")

	// Where the new server cannot try whether the model comes back (this one
	// names no questions to ask it), a person hears that it is there all the same.
	for _, name := range []string{"gen-0.genome", "gen-0.genome.escrow"} {
		require.NoError(t, os.Remove(filepath.Join(second.dir, "d", "genomes", name)))
	}
	target.client.Transport = other
	begin()
	a = goes("it is over", over)
	require.False(t, a.OK)
	require.Contains(t, a.Title, "Модель на новом сервере, но не проверена там")
	require.Contains(t, a.Text, target.pass.ServerLabel+": ")
	require.FileExists(t, filepath.Join(second.dir, "d", "genomes", "gen-0.genome.escrow"))
	p.settles()

	// Told to go in the middle of one, the program ends it, and leaves no
	// server on the list either. The next one tells of it.
	source, err = p.app.Server(firstID) // of the pass that was opened last
	require.NoError(t, err)
	takesItsTime(source)
	begin()
	goes("the first server is at it", func(*Act) bool { return len(p.overview(secondID).People) == 2 })
	require.ErrorIs(t, p.app.finish(t.Context()), errMoveCut)
	require.False(t, p.app.underWay())
	require.Contains(t, shows().Title, "Перенос оборван")
	again = startedOver(t, p.app.dir)
	require.Equal(t, *shows(), *again.act("ru", firstID, actMove))
	require.Len(t, again.overview(secondID).People, 1)
	code, body = p.do(http.MethodPost, "/api/move?lang=ru&server="+firstID+"&to="+secondID, "", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code, "nothing is begun any more")
	require.Contains(t, body, "Программа закрывается")
}

// roundTrip is a transport of a test's own.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// answer is what a listener would answer.
func answer(t *testing.T, status int, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}

// The program follows a restore check to its end. A question that gets no
// answer ends nothing, for the check goes on at the server; none for a while,
// or a refusal, does.
func TestBringBack(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		at    func(since time.Duration) (console.JobSummary, error) // what is answered so long after it began
		tells []string
		err   string
		after time.Duration
	}{
		"it comes back": {
			at: func(since time.Duration) (console.JobSummary, error) {
				switch {
				case since == 0:
					return console.JobSummary{Status: "running", State: "trust"}, nil
				case since == 2*time.Minute:
					return console.JobSummary{Status: "running", State: "validation"}, nil
				case since < 4*time.Minute:
					return console.JobSummary{}, io.ErrUnexpectedEOF
				}
				return console.JobSummary{Status: "succeeded"}, nil
			},
			tells: []string{"running trust", "running validation", "succeeded "}, after: 4 * time.Minute,
		},
		"it does not": {
			at:    func(time.Duration) (console.JobSummary, error) { return console.JobSummary{Status: "failed"}, nil },
			tells: []string{"failed "},
		},
		"no answer": {
			at:  func(time.Duration) (console.JobSummary, error) { return console.JobSummary{}, io.ErrUnexpectedEOF },
			err: "EOF", after: 2*time.Minute + time.Second,
		},
		"a refusal": {
			at: func(time.Duration) (console.JobSummary, error) {
				return console.JobSummary{}, &apiError{Status: http.StatusForbidden, ErrorBody: console.ErrorBody{Code: "not_listed", Message: "gone"}}
			},
			err: "not_listed",
		},
		"no worker takes it": {
			at: func(since time.Duration) (console.JobSummary, error) {
				if since == time.Minute { // one did, and went
					return console.JobSummary{Status: "running", State: "trust"}, nil
				}
				return console.JobSummary{Status: "queued", State: "unstarted"}, nil
			},
			tells: []string{"queued unstarted", "running trust", "queued unstarted"}, err: errNoWorker.Error(), after: 31*time.Minute + time.Second,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				s := &server{client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/v1/console/restore-check" {
						return answer(t, http.StatusOK, console.RestoreResponse{JobID: "job-0123456789abcdef"}), nil
					}
					job, err := c.at(time.Since(began))
					var refused *apiError
					if errors.As(err, &refused) {
						return answer(t, refused.Status, refused.ErrorBody), nil
					}
					if err != nil {
						return nil, err
					}
					return answer(t, http.StatusOK, job), nil
				})}, base: "https://server"}
				var told []string
				err := new(App).bringBack(t.Context(), s, "gen-0.genome", func(j console.JobSummary) {
					if now := j.Status + " " + j.State; len(told) == 0 || told[len(told)-1] != now {
						told = append(told, now)
					}
				})
				if c.err == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, c.err)
				}
				require.Equal(t, c.tells, told)
				require.Equal(t, c.after, time.Since(began))
			})
		})
	}
}

// The progress of a restore reads in plain words at each stage, and its end.
func TestTrialLine(t *testing.T) {
	t.Parallel()
	require.Nil(t, trialLine("ru", nil))
	require.Equal(t, TrialLine{Step: 1, Steps: checkSteps}, *trialLine("ru", &modelTrial{}), "the server has not said yet that it begins")
	ended := time.Now()
	for _, c := range []struct {
		job  console.JobSummary
		want TrialLine
	}{
		{console.JobSummary{Status: "queued", State: "unstarted"}, TrialLine{Stage: "ждёт рабочего сервера", Step: 1}},
		{console.JobSummary{Status: "running", State: "disclosure"}, TrialLine{Stage: "частями", Step: 2}},
		{console.JobSummary{Status: "succeeded", State: "release_authorized", GateLevel: "EXACT", Fixtures: 6}, TrialLine{Step: checkSteps, Over: true, Done: "точно такой же", Fixtures: 6, Seconds: 5}},
		{console.JobSummary{Status: "succeeded", State: "release_authorized", GateLevel: "EQUIVALENT", Fixtures: 6}, TrialLine{Step: checkSteps, Over: true, Done: "в пределах допуска", Fixtures: 6, Seconds: 5}},
		{console.JobSummary{Status: "failed", State: "incident_terminated", ErrorCode: "trust_denied", ErrorMessage: "operator stop in force"}, TrialLine{Step: checkSteps, Over: true, Failed: "аварийная остановка", Seconds: 5}},
		{console.JobSummary{Status: "failed", ErrorCode: "trust_denied", ErrorMessage: "destination measurement revoked by the operator"}, TrialLine{Step: checkSteps, Over: true, Failed: "отозвал доверие", Seconds: 5}},
		{console.JobSummary{Status: "failed", ErrorCode: "trust.stop_list_unavailable"}, TrialLine{Step: checkSteps, Over: true, Failed: "не может прочитать аварийную остановку", Seconds: 5}},
		{console.JobSummary{Status: "failed", State: "validation", ErrorCode: "gate_failed"}, TrialLine{Step: 4, Over: true, Failed: "не вернулась", Seconds: 5}},
	} {
		if c.want.Over {
			c.job.SubmittedAt, c.job.CompletedAt = ended.Add(-5*time.Second), &ended
			c.want.At = ended.UTC().Format(time.RFC3339)
		}
		line := *trialLine("ru", &modelTrial{check: &c.job, over: c.want.Over, at: ended})
		for _, has := range [][2]*string{{&line.Stage, &c.want.Stage}, {&line.Done, &c.want.Done}, {&line.Failed, &c.want.Failed}} {
			if *has[1] != "" || has[1] != &c.want.Stage {
				require.Contains(t, *has[0], *has[1])
				require.Equal(t, *has[1] == "", *has[0] == "")
			}
			*has[0], *has[1] = "", ""
		}
		c.want.Steps = checkSteps
		require.Equal(t, c.want, line)
	}
}

// checkCmd tells a script whether every server proved itself. It takes no
// orders: what was ordered in the window, which may be open beside it, stays as
// it is on the disk.
func TestCheckCommand(t *testing.T) {
	d := startDeployment(t, false)
	dir := t.TempDir()
	a, err := newApp(dir)
	require.NoError(t, err)
	_, err = a.Join(d.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	require.Equal(t, 0, checkCmd([]string{"--data-dir", dir, "--lang", "ru"}, io.Discard))
	require.NoDirExists(t, filepath.Join(dir, "acts"))
	p := startedOver(t, dir)
	p.orders("", true, "")
	s, err := p.app.Server("")
	require.NoError(t, err)
	s.with(func() { s.order = &stopOrder{Stop: true} }) // it goes on
	s.keepActs()
	ordered, err := os.ReadFile(s.actsPath)
	require.NoError(t, err)
	require.Contains(t, string(ordered), `"stop": {`)
	require.Equal(t, 0, checkCmd([]string{"--data-dir", dir}, io.Discard))
	still, err := os.ReadFile(s.actsPath)
	require.NoError(t, err)
	require.Equal(t, string(ordered), string(still))

	// One that cannot be opened is none that proved itself, and neither is one
	// whose journal is damaged.
	other := filepath.Join(dir, "servers", strings.Repeat("01", 8)+".json")
	require.NoError(t, os.WriteFile(other, []byte("{"), 0o600))
	require.Equal(t, 1, checkCmd([]string{"--data-dir", dir}, io.Discard))
	require.NoError(t, os.Remove(other))
	require.Equal(t, 0, checkCmd([]string{"--data-dir", dir}, io.Discard))
	require.NoError(t, s.marks.note(&shorterJournal{had: 9, has: 8}))
	require.Equal(t, 1, checkCmd([]string{"--data-dir", dir}, io.Discard))
	require.NoError(t, d.cmd.Process.Kill())
	_ = d.cmd.Wait()
	require.Equal(t, 1, checkCmd([]string{"--data-dir", dir}, io.Discard))
	require.Equal(t, 2, checkCmd([]string{"--no-such-flag"}, io.Discard))
	require.Equal(t, 1, checkCmd([]string{"--data-dir", t.TempDir()}, io.Discard), "a check of nothing is no proof")
}

// run opens the page once, finds a console already running, and goes when idle.
func TestRunFindsTheOneAlreadyRunning(t *testing.T) {
	dir := t.TempDir()
	a, err := newApp(dir)
	require.NoError(t, err)
	srv := httptest.NewServer(nil)
	defer srv.Close()
	srv.Config.Handler = newWeb(a, "tk", strings.TrimPrefix(srv.URL, "http://")).handler()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "running.url"), []byte(srv.URL+"/#t=tk"), 0o600))
	run := func(args ...string) (string, error) {
		var out strings.Builder
		err := runConsole(t.Context(), args, strings.NewReader(""), &out)
		return out.String(), err
	}
	said, err := run("--data-dir", dir, "--no-open")
	require.NoError(t, err, "it says where the page is and leaves")
	require.Empty(t, said)
	said, err = run("--data-dir", dir, "--window")
	require.NoError(t, err)
	require.Equal(t, srv.URL+"/#t=tk\n", said, "to the window that started it, on standard output")
	said, err = run("--data-dir", filepath.Join(dir, "running.url", "nowhere"), "--window")
	require.Error(t, err)
	require.Equal(t, err.Error()+"\n", said, "or why there is none")
	_, err = run("--no-such-flag")
	require.Error(t, err)
	_, err = run("--data-dir", dir, "--no-open", filepath.Join(dir, "no-such-pass"))
	require.Error(t, err)
}

// The program answers to the name of this computer alone.
func TestHostAllowed(t *testing.T) {
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	w := newWeb(a, "tk", "127.0.0.1:1")
	require.True(t, w.hostAllowed("localhost:1"))
	require.False(t, w.hostAllowed("localhost:2"))
	require.False(t, w.hostAllowed("evil.example:1"))
}
