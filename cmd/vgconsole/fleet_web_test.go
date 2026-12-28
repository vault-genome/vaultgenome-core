// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
)

func pageOf(t *testing.T, a *App) *page {
	const addr = "127.0.0.1:7000"
	return &page{t: t, app: a, host: addr, h: newWeb(a, "tk", addr).handler()}
}

// The operator's whole path through the page: nothing open yet, the pass, the
// fleet, the stop, and the way back.
func TestFleetPage_ThePathOfTheOperator(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "identity.seed"), c.ring.Operator.Seed(), 0o600))
	a, err := newApp(dir)
	require.NoError(t, err)
	p := pageOf(t, a)

	code, body := p.do(http.MethodGet, "/", "", nil)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, string(fleetHTML), body, "the first screen is the fleet's page, with nothing on it")
	_, body = p.do(http.MethodGet, "/servers", "", nil)
	require.Equal(t, string(indexHTML), body)
	_, body = p.do(http.MethodGet, "/api/fleet", "", nil)
	require.JSONEq(t, `{"pass":false,"can_stop":false}`, body)
	code, body = p.do(http.MethodPost, "/api/fleet/stop", `{"stop":true}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.JSONEq(t, `{"error":"Open the pass of a fleet first."}`, body)

	for _, path := range []string{"/api/open", "/api/join"} { // the page of single servers has the other
		code, body = p.do(http.MethodPost, path, string(c.pass("")), nil)
		require.Equal(t, http.StatusOK, code, body)
		require.JSONEq(t, `{"page":"/"}`, body)
	}
	var shown fleetAnswer
	ask := func() string {
		shown = fleetAnswer{}
		_, body := p.do(http.MethodGet, "/api/fleet", "", &shown)
		return body
	}
	ask()
	require.True(t, shown.Pass)
	require.True(t, shown.CanStop)
	require.Equal(t, console.FleetAsking, shown.State)
	asks(a.Fleet())
	require.Contains(t, ask(), `"state":"running"`)
	require.Equal(t, uint32(1), shown.Primary)

	code, body = p.do(http.MethodPost, "/api/fleet/stop", `{"stop":true}`, &shown)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, console.FleetStopping, shown.State)
	brings(a.Fleet())
	asks(a.Fleet())
	ask()
	require.Equal(t, console.FleetStopped, shown.State)
	p.do(http.MethodPost, "/api/fleet/stop", `{"stop":false}`, &shown)
	require.Equal(t, console.FleetResuming, shown.State)
	for _, neither := range []string{`stop`, `{}`, `{"stop":null}`} { // a stop is lifted by whoever says so
		code, _ = p.do(http.MethodPost, "/api/fleet/stop", neither, nil)
		require.Equal(t, http.StatusUnprocessableEntity, code)
	}
	require.Equal(t, uint64(3), a.Fleet().stops.last())

	code, body = p.do(http.MethodPost, "/api/open", "a photo", nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, ".vgpass")
}

// Somebody who was invited sees the fleet, and cannot stop it.
func TestFleetPage_SomebodyWhoWasInvited(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	a := c.person("Anna").app
	p := pageOf(t, a)
	asks(a.Fleet())
	var shown fleetAnswer
	p.do(http.MethodGet, "/api/fleet", "", &shown)
	require.Equal(t, console.FleetRunning, shown.State)
	require.False(t, shown.CanStop)
	code, body := p.do(http.MethodPost, "/api/fleet/stop", `{"stop":true}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.JSONEq(t, `{"error":"Only the operator of the fleet can stop it, or resume it."}`, body)
}

// Whoever has the passes of single servers, and of no fleet, gets the page of
// those; and with a fleet's pass, the fleet.
func TestFleetPage_WhichPageComesFirst(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	a := c.person("Anna").app
	f := a.fleet
	p := pageOf(t, a)
	a.servers["x"] = &server{id: "x", known: &known{}}
	_, body := p.do(http.MethodGet, "/", "", nil)
	require.Equal(t, string(fleetHTML), body)
	a.fleet = nil
	_, body = p.do(http.MethodGet, "/", "", nil)
	require.Equal(t, string(indexHTML), body)
	a.fleet = f

	// Of a person who has both, each page knows of the other, and the fleet's
	// says where something is told on the one of the single servers.
	fleet := func() (is fleetAnswer) {
		t.Helper()
		code, body := p.do(http.MethodGet, "/api/fleet", "", &is)
		require.Equal(t, http.StatusOK, code, body)
		return is
	}
	require.True(t, fleet().Servers)
	require.False(t, fleet().Told)
	require.True(t, a.actsNow("en").Fleet)
	a.servers["x"].away = &modelMove{}
	require.True(t, fleet().Servers && fleet().Told)
	delete(a.servers, "x")
	require.False(t, fleet().Servers || fleet().Told)
	a.unopened = []unopened{{file: "servers/x.json"}}
	require.True(t, fleet().Servers && fleet().Told)
	a.fleet = nil
	require.False(t, a.actsNow("en").Fleet)
	_, body = p.do(http.MethodGet, "/", "", nil)
	require.Equal(t, string(indexHTML), body)
	a.fleet = f
}

// The page asks nothing of anybody but this program, and has nothing in it
// that a person would have to ask about.
func TestFleetPage_IsWhole(t *testing.T) {
	html := string(fleetHTML)
	require.NotContains(t, html, "http://")
	require.NotContains(t, html, "https://")
	require.NotContains(t, html, "@import")
	_, script, ok := strings.Cut(html, "<script>")
	require.True(t, ok)
	require.NotContains(t, script, "innerHTML=`${", "what a policy says is text on the page, and never markup")
}

// Whatever leaves a server out of the custodians' order has its words on the
// screen, and the screen has words for nothing else: each filter the board
// names (internal/vault/failover/board.go), but the one that is the primary
// itself, whose tile says what the fleet does.
func TestFleetPage_SaysWhyAServerIsNotReady(t *testing.T) {
	board, err := parser.ParseFile(token.NewFileSet(), "../../internal/vault/failover/board.go", nil, 0)
	require.NoError(t, err)
	var filters []string
	ast.Inspect(board, func(n ast.Node) bool {
		if c, ok := n.(*ast.ValueSpec); ok && strings.HasPrefix(c.Names[0].Name, "Filter") && c.Names[0].Name != "FilterPrimary" {
			name, err := strconv.Unquote(c.Values[0].(*ast.BasicLit).Value)
			require.NoError(t, err)
			filters = append(filters, name)
		}
		return true
	})
	require.Greater(t, len(filters), 5, "the board's filters, as its source names them")
	why := regexp.MustCompile(`(?s)\nfunction why\(s\)\{\n.*?\n\}\n`).FindString(string(fleetHTML))
	var said []string
	for _, c := range regexp.MustCompile(`(?m)^\s*case"([^"]*)":return(.+);$`).FindAllStringSubmatch(why, -1) {
		require.NotContains(t, c[2], `""`, "%s has words", c[1])
		said = append(said, c[1])
	}
	require.ElementsMatch(t, filters, said)
}

// Opened again, with a pass, the program gives it to the one that runs.
func TestRunGivesThePassToTheOneRunning(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	srv := httptest.NewServer(nil)
	defer srv.Close()
	srv.Config.Handler = newWeb(a, "tk", strings.TrimPrefix(srv.URL, "http://")).handler()
	url := srv.URL + "/#t=tk"
	require.NoError(t, os.WriteFile(filepath.Join(a.dir, "running.url"), []byte(url), 0o600))
	a.attend()
	t.Cleanup(a.close)
	file := filepath.Join(t.TempDir(), "anna.vgpass")
	require.NoError(t, os.WriteFile(file, c.pass("Anna"), 0o600))
	require.NoError(t, runConsole(t.Context(), []string{"--data-dir", a.dir, "--no-open", file}, strings.NewReader(""), io.Discard))
	require.NotNil(t, a.Fleet())
	shows(t, a, console.FleetRunning)

	require.EqualError(t, handOver(url, newCustody(t).pass("")), plainError("en", errAnotherFleet))
	require.ErrorContains(t, handOver(srv.URL+"/#t=another", nil), "403")
	require.ErrorContains(t, handOver("https://evil.example/#t=tk", nil), "not the address of a console")
	require.Error(t, askRunning("http://127.0.0.1:1/#t=tk", http.MethodGet, "/api/ping", nil, time.Second))
}

// runs has the program run as it is started, until its end is asked for: end
// has it go as a signal does, and gives what it returned.
func runs(t *testing.T, in io.Reader, args ...string) (url string, said func() string, end func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	port, home := freePorts(t, 1)[0], args[1]
	require.Equal(t, "--data-dir", args[0])
	var mu sync.Mutex
	var out strings.Builder
	ended := make(chan error, 1)
	go func() {
		ended <- runConsole(ctx, append([]string{"--port", port[strings.LastIndex(port, ":")+1:], "--token", "tk"}, args...), in, writer(func(p []byte) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			return out.Write(p)
		}))
	}()
	end = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-ended:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("it did not end")
		}
	})
	t.Cleanup(func() { _ = end() })
	url = "http://" + port + "/#t=tk"
	require.Eventually(t, func() bool { return askRunning(url, http.MethodGet, "/api/ping", nil, time.Second) == nil }, 10*time.Second, 20*time.Millisecond)
	raw, err := os.ReadFile(filepath.Join(home, "running.url"))
	require.NoError(t, err)
	require.Equal(t, url, string(raw))
	info, err := os.Stat(filepath.Join(home, "running.url"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "it lets whoever reads it do what the person may")
	return url, func() string { mu.Lock(); defer mu.Unlock(); return out.String() }, end
}

type writer func(p []byte) (int, error)

func (w writer) Write(p []byte) (int, error) { return w(p) }

// The program run with a pass opens it, asks the machines by itself, and
// tells its page. A file that is no pass it names, and goes on.
func TestRunOpensThePassItIsGiven(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	dir := t.TempDir()
	good, bad, home := filepath.Join(dir, "anna.vgpass"), filepath.Join(dir, "photo"), filepath.Join(dir, "home")
	require.NoError(t, os.WriteFile(good, c.pass("Anna"), 0o600))
	require.NoError(t, os.WriteFile(bad, []byte("a photo"), 0o600))
	url, said, end := runs(t, strings.NewReader(""), "--data-dir", home, "--no-open", bad, good)
	require.Eventually(t, func() bool {
		if askRunning(url, http.MethodGet, "/api/fleet", nil, time.Second) != nil {
			return false
		}
		for _, k := range c.machines {
			if k.times(askFleet) == 0 {
				return false
			}
		}
		return true
	}, 10*time.Second, 20*time.Millisecond)
	for _, k := range c.machines {
		require.Equal(t, 1, k.times(askJoin))
	}
	require.NoError(t, end())
	require.Empty(t, said(), "nobody reads its standard output")
	require.NoFileExists(t, filepath.Join(home, "running.url"))
	require.Error(t, askRunning(url, http.MethodGet, "/api/ping", nil, time.Second))
}

// The application's window starts the program, reads on its standard output
// where the page is, and holds its standard input for as long as it stands.
func TestRunInAWindow(t *testing.T) {
	t.Parallel()
	home := filepath.Join(t.TempDir(), "home")
	held, window := io.Pipe()
	url, said, end := runs(t, held, "--data-dir", home, "--window")
	require.Eventually(t, func() bool { return said() == url+"\n" }, 5*time.Second, 10*time.Millisecond)
	_, err := window.Write([]byte("what is held is read"))
	require.NoError(t, err)
	require.NoError(t, window.Close())
	require.Never(t, func() bool { return askRunning(url, http.MethodGet, "/api/ping", nil, time.Second) != nil }, 1500*time.Millisecond, 100*time.Millisecond,
		"another window may have this page open")

	// One that was started after it, and is asked for its page now, keeps its address.
	later := filepath.Join(home, "running.url")
	require.NoError(t, os.WriteFile(later, []byte("http://127.0.0.1:1/#t=another"), 0o600))
	require.NoError(t, end())
	require.FileExists(t, later)

	held, window = io.Pipe()
	gone := ended(held)
	select {
	case <-gone:
		t.Fatal("the window still stands")
	case <-time.After(20 * time.Millisecond):
	}
	require.NoError(t, window.Close())
	<-gone
}

// A disk that does not take the program's address keeps nobody from the page: it
// has the stop on it.
func TestRunWhereItsAddressIsNotKept(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "running.url", "in its place"), 0o700))
	said, page := io.Pipe()
	ctx, goes := context.WithCancel(t.Context())
	defer goes()
	ended := make(chan error, 1)
	held, window := io.Pipe()
	defer func() { _ = window.Close() }()
	go func() {
		err := runConsole(ctx, []string{"--data-dir", home, "--window", "--token", "tk"}, held, page)
		_ = page.Close()
		ended <- err
	}()
	url, err := bufio.NewReader(said).ReadString('\n')
	require.NoError(t, err)
	require.NoError(t, askRunning(strings.TrimSpace(url), http.MethodGet, "/api/acts", nil, 10*time.Second))
	goes()
	go func() { _, _ = io.Copy(io.Discard, said) }()
	require.NoError(t, <-ended)
	require.DirExists(t, filepath.Join(home, "running.url", "in its place"))
}

// The program is told to go while a page waits for a server that does not
// answer, or while a browser holds a connection that it opened in advance and
// has asked nothing over, and another whose question has come by half. The page
// is not waited for. The other two are no error, and have two seconds.
func TestRunEndsWhateverAPageIsAt(t *testing.T) {
	t.Parallel()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	p, s, _ := scripted(t, t.TempDir(), false)
	s.pass.Address = silent.Addr().String()
	require.NoError(t, s.keep())
	opens := func(address string) net.Conn {
		conn, err := net.Dial("tcp", address)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	starts := func() (page net.Conn, end func() error) {
		url, _, end := runs(t, strings.NewReader(""), "--data-dir", p.app.dir, "--no-open")
		return opens(strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/#t=tk")), end
	}

	page, end := starts()
	const invite = `{"name":"Oleg","role":"viewer"}`
	_, err = fmt.Fprintf(page, "POST /api/invite?server=%s HTTP/1.1\r\nHost: %s\r\n%s: tk\r\nContent-Length: %d\r\n\r\n%s", s.id, page.RemoteAddr(), tokenHeader, len(invite), invite)
	require.NoError(t, err)
	asked, err := silent.Accept()
	require.NoError(t, err)
	defer func() { _ = asked.Close() }()
	began := time.Now()
	require.NoError(t, end())
	require.Less(t, time.Since(began), 2*time.Second)

	idle, end := starts()
	half := opens(idle.RemoteAddr().String())
	_, err = fmt.Fprintf(half, "POST /api/seen HTTP/1.1\r\nHost: %s\r\n%s: tk\r\nContent-Length: 2\r\n\r\n{", half.RemoteAddr(), tokenHeader)
	require.NoError(t, err)
	// Connections are taken in the order in which they were opened: once one opened
	// after those two is answered, the program has both. askRunning would ask over
	// one that is kept from before them.
	later := opens(idle.RemoteAddr().String())
	_, err = fmt.Fprintf(later, "GET /api/ping HTTP/1.1\r\nHost: %s\r\n%s: tk\r\n\r\n", later.RemoteAddr(), tokenHeader)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(later), nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	began = time.Now()
	require.NoError(t, end())
	require.GreaterOrEqual(t, time.Since(began), 2*time.Second, "what is on its way has so long to get there")
}

// A connection over which nothing is asked is given five seconds, and is not
// kept: whoever opened enough of them would have them all.
func TestAConnectionThatAsksNothingIsClosed(t *testing.T) {
	t.Parallel()
	url, _, end := runs(t, strings.NewReader(""), "--data-dir", t.TempDir(), "--no-open")
	began := time.Now()
	page, err := net.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/#t=tk"))
	require.NoError(t, err)
	defer func() { _ = page.Close() }()
	require.NoError(t, page.SetReadDeadline(began.Add(30*time.Second)))
	_, err = page.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.GreaterOrEqual(t, time.Since(began), 5*time.Second)
	require.NoError(t, end())
}

// Told to go before the custodians have the operator's stop, the program says
// so; the next one brings it (TestFleet_AStopWaitsForTheMachinesToComeBack).
func TestRunSaysWhatIsStillOnItsWay(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	home := c.operator().app.dir
	for _, k := range c.machines {
		k.srv.Close()
	}
	url, _, end := runs(t, strings.NewReader(""), "--data-dir", home, "--no-open")
	require.NoError(t, askRunning(url, http.MethodPost, "/api/fleet/stop", []byte(`{"stop":true}`), time.Second))
	require.ErrorIs(t, end(), errOnItsWay)
}

// The program goes when nobody has asked it anything for a while; where a
// window started it, soon after that is gone and not before; and never while
// what the operator signed is on its way.
func TestUnneeded(t *testing.T) {
	t.Parallel()
	alone := func(t *testing.T) *web {
		a, err := newApp(t.TempDir())
		require.NoError(t, err)
		return newWeb(a, "tk", "127.0.0.1:1")
	}
	asks := func(w *web) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = w.addr
		w.handler().ServeHTTP(httptest.NewRecorder(), req)
	}
	after := func(t *testing.T, want time.Duration, w *web, windowGone <-chan struct{}, meanwhile func()) {
		t.Helper()
		start := time.Now()
		ended := w.unneeded(t.Context(), windowGone)
		time.Sleep(time.Second / 2) // what is done here is done between two looks
		meanwhile()
		<-ended
		require.Equal(t, want, time.Since(start))
	}
	t.Run("in a browser", func(t *testing.T) {
		w := alone(t)
		synctest.Test(t, func(t *testing.T) {
			after(t, 27*time.Minute+time.Second, w, nil, func() {
				for range 7 {
					time.Sleep(time.Minute)
					asks(w)
				}
			})
		})
	})
	t.Run("in a window", func(t *testing.T) {
		w := alone(t)
		synctest.Test(t, func(t *testing.T) {
			window := make(chan struct{})
			after(t, 9*time.Hour+2*time.Minute+time.Second, w, window, func() {
				time.Sleep(9 * time.Hour) // under other windows its page may ask nothing
				close(window)
				time.Sleep(30 * time.Second)
				asks(w) // another window has it open
			})
		})
	})
	t.Run("with a stop on its way", func(t *testing.T) {
		f := newCustody(t).operator()
		require.NoError(t, f.Stop(true))
		w := newWeb(f.app, "tk", "127.0.0.1:1")
		synctest.Test(t, func(t *testing.T) {
			gone := make(chan struct{})
			close(gone)
			after(t, time.Hour+time.Second, w, gone, func() {
				time.Sleep(time.Hour)
				f.mu.Lock()
				defer f.mu.Unlock()
				f.stops.Arrived = f.stops.last()
			})
		})
	})
	t.Run("with a model on its way", func(t *testing.T) {
		for _, window := range []bool{false, true} {
			w := alone(t)
			m := &modelMove{}
			s := &server{id: "a", known: &known{away: m}}
			w.app.servers[s.id] = s
			synctest.Test(t, func(t *testing.T) {
				limit := 20 * time.Minute
				var gone chan struct{}
				if window {
					gone, limit = make(chan struct{}), 90*time.Second
					close(gone)
				}
				after(t, 5*time.Hour+limit, w, gone, func() {
					time.Sleep(5 * time.Hour)
					s.with(func() { m.Over = true })
				})
			})
		}
	})
	t.Run("told to go", func(t *testing.T) {
		w := alone(t)
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			ended := w.unneeded(ctx, nil)
			time.Sleep(time.Minute)
			start := time.Now()
			cancel()
			<-ended
			require.Zero(t, time.Since(start))
		})
	})
}
